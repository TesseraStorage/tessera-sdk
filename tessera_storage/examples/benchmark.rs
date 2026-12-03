use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::io::{BufRead, stdin};
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use directories::ProjectDirs;
use indicatif::{ProgressBar, ProgressState, ProgressStyle};
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use tessera_storage::{
    AppKey, AppMetadata, Builder, DateTime, DownloadOptions, Hash256, Object, Sdk, ShardFailure,
    ShardFailureKind, SlabFailure, UploadOptions, Utc, generate_recovery_phrase,
};
use tokio::fs;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, copy};

const APP_META: AppMetadata = AppMetadata {
    id: tessera_storage::app_id!(
        "5c0b1af28e6ac76395b2087ea987297b9c496f90d2ab3e3d3d07980ae4c43633"
    ),
    name: "Benchmark",
    description: "A simple upload and download benchmark for the SDK",
    service_url: "https://sia.tech",
    logo_url: None,
    callback_url: None,
};

const DEFAULT_INDEXER: &str = "https://index.tessera.storage";
const DEFAULT_PROFILE: &str = "default";

/// Help text shared by `run` and `download`. Kept in one place so the two
/// flags cannot drift.
const SHARD_FAILURES_REPORT_HELP: &str = "\
Write a JSON report of every failed shard read during the download. \
Each failure is classified as out_of_funds, transport, host_refused_other, \
or unknown. Only out_of_funds counts toward peak_fund_refusals_per_slab; \
peak_refusals_per_slab still counts every failure. The file is written \
even when the download stops early. valid is false when the run was \
aborted or incomplete, when any slab failed, when transport failures are \
at least 5% of shard attempts, or when attempts are below 10 per slab. \
The process exits non-zero unless valid is true, so a wrapper can refuse \
to act on the file.";

#[derive(Parser)]
#[command(name = "benchmark", about = "Benchmark Sia uploads and downloads")]
struct Cli {
    /// Profile to use. Each profile binds an app key to an indexer.
    #[arg(long, default_value = DEFAULT_PROFILE, global = true)]
    profile: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Authorize the app against an indexer and store the resulting key under
    /// the chosen profile, so subsequent runs can skip the auth flow.
    Login {
        /// Indexer URL to authorize against. Recorded on the profile.
        #[arg(long, default_value = DEFAULT_INDEXER)]
        indexer: String,

        /// Generate a new recovery phrase instead of prompting for one.
        #[arg(long)]
        new: bool,
    },
    /// Run the upload/download benchmark using a stored profile.
    Run {
        /// Size of the data to upload and download in bytes (default: 120 MiB)
        #[arg(short, long, default_value_t = 120 * 1024 * 1024)]
        size: usize,

        /// Warms the SDK by doing a smaller upload and download before the actual benchmark
        /// to seed the upload and download pipeline's metrics.
        #[arg(short, long)]
        warm: bool,

        /// Maximum number of slabs buffered in memory during upload.
        #[arg(long)]
        upload_max_buffered_slabs: Option<usize>,

        /// Maximum number of chunks buffered in memory during download.
        #[arg(long)]
        download_max_buffered_chunks: Option<usize>,

        /// Print a per-host breakdown of shards and throughput after the run.
        #[arg(long)]
        host_summary: bool,

        #[arg(long, help = SHARD_FAILURES_REPORT_HELP)]
        shard_failures_report: Option<PathBuf>,
    },
    /// Download an existing object by its key -- no upload. Use this
    /// against an already-pinned object (e.g. the 50 GiB baseline) instead
    /// of the upload+download roundtrip `run` does.
    Download {
        /// Hex-encoded object key (Hash256), as returned by the indexer /
        /// whatever recorded it when the object was originally uploaded.
        #[arg(long)]
        object_key: String,

        /// Maximum number of chunks buffered in memory during download.
        #[arg(long)]
        download_max_buffered_chunks: Option<usize>,

        /// Write the downloaded bytes here instead of discarding them
        /// (e.g. to sha256-check against a known-good hash afterwards).
        #[arg(long)]
        output: Option<PathBuf>,

        #[arg(long, help = SHARD_FAILURES_REPORT_HELP)]
        shard_failures_report: Option<PathBuf>,

        /// Don't abort the whole download when a slab can't reach its
        /// minimum shard count -- zero-fill that chunk and keep going
        /// through the rest of the object, so a full file can be walked
        /// under real stress instead of stopping at the first failure.
        /// The report's total/failed slab counts become meaningful with
        /// this set; without it, the run always stops at slab 1 of any
        /// failure. NOT for retrieving usable content -- failed slabs
        /// come back as zero bytes, not real data.
        #[arg(long)]
        continue_on_slab_failure: bool,

        /// Starting number of concurrent in-flight shard reads per slab
        /// recovery, before the adaptive controller adjusts it. SDK
        /// default: 8.
        #[arg(long)]
        initial_inflight: Option<usize>,

        /// Floor the adaptive inflight controller will not go below.
        /// SDK default: 1.
        #[arg(long)]
        min_inflight: Option<usize>,

        /// How many chunks ahead of the read head are allowed to start
        /// racing a slow host's response. SDK default: 3.
        #[arg(long)]
        race_window: Option<usize>,

        /// Multiplier on the estimated read time before a chunk starts
        /// racing a slow host with a second request. SDK default: 1.5.
        #[arg(long)]
        race_factor: Option<f64>,

        /// How many extra candidate shards (beyond min_shards) a slab
        /// recovery starts downloading up front, as a multiplier on
        /// min_shards. SDK default: 1.5.
        #[arg(long)]
        overprovision_factor: Option<f64>,

        /// Per-shard-read RPC timeout, in seconds. SDK default: 60.
        #[arg(long)]
        shard_read_timeout_secs: Option<u64>,

        /// Initial per-chunk size in bytes. SDK default: 32768 (32 KiB).
        #[arg(long)]
        initial_chunk_size: Option<usize>,

        /// Upper bound per-chunk size in bytes. SDK default: 1048576 (1 MiB).
        #[arg(long)]
        max_chunk_size: Option<usize>,
    },
    /// List configured profiles.
    Profiles,
}

fn progress_bar(size: u64, msg: &'static str) -> ProgressBar {
    let pb = ProgressBar::new(size);
    pb.set_style(
        ProgressStyle::with_template(
            "{msg} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bitrate}, {eta})",
        )
        .unwrap()
        .with_key("bitrate", |state: &ProgressState, w: &mut dyn std::fmt::Write| {
            let elapsed = state.elapsed();
            let rate = if elapsed.is_zero() {
                "0.00 bps".to_string()
            } else {
                format_bitrate(state.pos(), elapsed)
            };
            let _ = w.write_str(&rate);
        })
        .progress_chars("=>-"),
    );
    pb.set_message(msg);
    pb
}

// A reader that produces a deterministic stream of random bytes based on a seed.
struct SeededReader {
    rng: SmallRng,
    remaining: usize,
}

impl SeededReader {
    fn new(seed: u64, size: usize) -> Self {
        Self {
            rng: SmallRng::seed_from_u64(seed),
            remaining: size,
        }
    }
}

impl AsyncRead for SeededReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let n = buf.remaining().min(self.remaining);
        let dst = buf.initialize_unfilled_to(n);
        self.rng.fill_bytes(dst);
        buf.advance(n);
        self.remaining -= n;
        Poll::Ready(Ok(()))
    }
}

struct SeededVerifier {
    rng: SmallRng,
    size: usize,
    remaining: usize,
    start: Instant,
    ttfb: Option<Duration>,
    elapsed: Vec<Duration>,
    progress: ProgressBar,
}

impl SeededVerifier {
    fn new(seed: u64, size: usize, progress: ProgressBar) -> Self {
        let now = Instant::now();
        Self {
            rng: SmallRng::seed_from_u64(seed),
            size,
            remaining: size,
            start: now,
            ttfb: None,
            elapsed: Vec::new(),
            progress,
        }
    }

    fn ttfb(&self) -> Option<Duration> {
        self.ttfb
    }

    fn gap_max(&self) -> Option<Duration> {
        if self.elapsed.is_empty() {
            return None;
        }
        self.elapsed.windows(2).map(|w| w[1] - w[0]).max()
    }
}

impl AsyncWrite for SeededVerifier {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let now = Instant::now();
        if self.ttfb.is_none() {
            self.ttfb = Some(now - self.start);
        }
        let elapsed = now - self.start;
        let mut expected = vec![0u8; buf.len()];
        self.rng.fill_bytes(&mut expected);
        if buf.len() > self.remaining {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("expected {} more bytes, got {}", self.remaining, buf.len()),
            )));
        }
        if buf != expected.as_slice() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("data mismatch at byte {}", self.size - self.remaining),
            )));
        }
        self.remaining -= buf.len();
        self.elapsed.push(elapsed);
        self.progress.inc(buf.len() as u64);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.remaining != 0 {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("expected {} more bytes", self.remaining),
            )));
        }
        Poll::Ready(Ok(()))
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    for &unit in UNITS {
        if value < 1024.0 {
            return format!("{value:.2} {unit}");
        }
        if unit == UNITS[UNITS.len() - 1] {
            return format!("{value:.2} {unit}");
        }
        value /= 1024.0;
    }
    unreachable!()
}

fn format_bitrate(bytes: u64, duration: Duration) -> String {
    let bits_per_sec = (bytes as f64 * 8.0) / duration.as_secs_f64();
    const UNITS: &[&str] = &["bps", "Kbps", "Mbps", "Gbps", "Tbps"];
    let mut value = bits_per_sec;
    for &unit in UNITS {
        if value < 1000.0 {
            return format!("{value:.2} {unit}");
        }
        if unit == UNITS[UNITS.len() - 1] {
            return format!("{value:.2} {unit}");
        }
        value /= 1000.0;
    }
    unreachable!()
}

#[derive(Default, Deserialize, Serialize)]
struct Config {
    #[serde(default)]
    profiles: BTreeMap<String, Profile>,
}

#[derive(Deserialize, Serialize)]
struct Profile {
    indexer: String,
    /// 32-byte app key, hex-encoded.
    app_key: String,
}

fn config_path() -> Result<PathBuf, Box<dyn Error>> {
    let dirs = ProjectDirs::from("tech", "Sia", "sia-benchmark")
        .ok_or("could not determine config directory")?;
    Ok(dirs.config_dir().join("config.toml"))
}

async fn load_config() -> Result<Config, Box<dyn Error>> {
    let path = config_path()?;
    match fs::read_to_string(&path).await {
        Ok(text) => Ok(toml::from_str(&text)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(e.into()),
    }
}

async fn save_config(config: &Config) -> Result<PathBuf, Box<dyn Error>> {
    let path = config_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).await?;
    }
    fs::write(&path, toml::to_string_pretty(config)?).await?;
    Ok(path)
}

async fn read_profile(profile: &str) -> Result<(String, AppKey), Box<dyn Error>> {
    let config = load_config().await?;
    let p = config.profiles.get(profile).ok_or_else(|| {
        format!("profile `{profile}` not found; run `benchmark --profile {profile} login` first")
    })?;
    let mut buf = [0u8; 32];
    hex::decode_to_slice(&p.app_key, &mut buf)?;
    Ok((p.indexer.clone(), AppKey::import(buf)))
}

async fn upsert_profile(
    profile: &str,
    indexer: &str,
    key: &AppKey,
) -> Result<PathBuf, Box<dyn Error>> {
    let mut config = load_config().await?;
    config.profiles.insert(
        profile.to_string(),
        Profile {
            indexer: indexer.trim().to_string(),
            app_key: hex::encode(key.export()),
        },
    );
    save_config(&config).await
}

async fn login(profile: &str, indexer: &str, new: bool) -> Result<(), Box<dyn Error>> {
    let builder = Builder::new(indexer, APP_META)?;
    let builder = builder.request_connection().await?;
    println!(
        "Visit the following URL to authorize the application: {}",
        builder.response_url()
    );
    let builder = builder.wait_for_approval().await?;
    println!("Connection approved!");

    let phrase = if new {
        let phrase = generate_recovery_phrase();
        println!("Generated recovery phrase (write it down):\n  {phrase}");
        phrase
    } else {
        println!("Enter recovery phrase:");
        stdin()
            .lock()
            .lines()
            .next()
            .ok_or("failed to read recovery phrase")??
    };

    let sdk = builder.register(&phrase).await?;
    let path = upsert_profile(profile, indexer, sdk.app_key()).await?;
    println!(
        "Profile `{profile}` saved to {} (indexer: {indexer})",
        path.display()
    );
    Ok(())
}

async fn connect(profile: &str) -> Result<Sdk, Box<dyn Error>> {
    let (indexer, app_key) = read_profile(profile).await?;
    let builder = Builder::new(&indexer, APP_META)?;
    let sdk = builder.connected(&app_key).await?.ok_or_else(|| {
        format!("app key for profile `{profile}` is not authenticated; run `benchmark --profile {profile} login`")
    })?;
    let account = sdk.account().await?;
    if !account.ready {
        return Err("account is not ready yet — the indexer is still propagating registration on the network; try again shortly".into());
    }
    Ok(sdk)
}

async fn list_profiles() -> Result<(), Box<dyn Error>> {
    let config = load_config().await?;
    if config.profiles.is_empty() {
        println!("No profiles configured. Run `benchmark login` to create one.");
        return Ok(());
    }
    let pad = config.profiles.keys().map(|n| n.len()).max().unwrap_or(0);
    for (name, profile) in &config.profiles {
        println!("  {name:<pad$}  {}", profile.indexer);
    }
    Ok(())
}

#[derive(Default)]
struct HostStat {
    shards: usize,
    bytes: u64,
    /// Summed per-shard transfer time. Shards to the same host can overlap, so
    /// this overcounts wall-clock; it estimates the per-connection rate.
    elapsed: Duration,
}

type HostStats = Arc<Mutex<HashMap<String, HostStat>>>;

fn record_shard(stats: &HostStats, host: String, bytes: u64, elapsed: Duration) {
    let mut map = stats.lock().unwrap();
    let entry = map.entry(host).or_default();
    entry.shards += 1;
    entry.bytes += bytes;
    entry.elapsed += elapsed;
}

fn print_host_summary(label: &str, stats: &HostStats) {
    let map = stats.lock().unwrap();
    if map.is_empty() {
        return;
    }
    let rate = |s: &HostStat| {
        if s.elapsed.is_zero() {
            0.0
        } else {
            s.bytes as f64 / s.elapsed.as_secs_f64()
        }
    };
    let mut rows: Vec<_> = map.iter().collect();
    rows.sort_by(|a, b| rate(b.1).total_cmp(&rate(a.1)));
    println!("\n{label} per-host summary ({} hosts):", map.len());
    for (host, s) in &rows {
        println!(
            "  {host}  {:>4} shards  {:>11}  {}",
            s.shards,
            format_bytes(s.bytes),
            format_bitrate(s.bytes, s.elapsed),
        );
    }
    let total: u64 = map.values().map(|s| s.bytes).sum();
    println!("  total {} across {} hosts", format_bytes(total), map.len());
}

// Runs an upload/download roundtrip purely to seed the pipeline metrics. It
// shows progress bars and verifies the data, but records no host stats and
// prints no results.
async fn warmup(
    sdk: &Sdk,
    size: usize,
    upload_options: UploadOptions,
    download_options: DownloadOptions,
) -> Result<(), Box<dyn Error>> {
    let seed: u64 = rand::random();
    let reader = SeededReader::new(seed, size);

    let encoded_size = tessera_storage::encoded_size(
        size as u64,
        upload_options.data_shards,
        upload_options.parity_shards,
    );
    let upload_progress = progress_bar(size as u64, "warm up ");
    let upload_progress_cb = upload_progress.clone();
    let encoded_uploaded = Arc::new(AtomicU64::new(0));
    let unencoded_size = size as u64;

    let upload_options = upload_options.on_shard_uploaded(move |p| {
        let encoded = encoded_uploaded.fetch_add(p.shard_size as u64, Ordering::Relaxed)
            + p.shard_size as u64;
        let unencoded = (encoded as u128 * unencoded_size as u128 / encoded_size as u128) as u64;
        upload_progress_cb.set_position(unencoded);
    });
    let obj = sdk
        .upload(Object::default(), reader, upload_options)
        .await?;
    upload_progress.finish();

    let download_progress = progress_bar(size as u64, "warm dl ");
    let mut verifier = SeededVerifier::new(seed, size, download_progress.clone());
    let mut reader = sdk.download(&obj, download_options).await?;
    copy(&mut reader, &mut verifier).await?;
    download_progress.finish();
    Ok(())
}

/// Runs the actual download body (fetch reader + copy to `output` or
/// discard), returning the number of bytes actually received. Split out of
/// `download_only` so the caller can flush the shard-failures report on
/// either outcome, not just success.
async fn run_download_body(
    sdk: &Sdk,
    obj: &Object,
    download_options: DownloadOptions,
    output: Option<PathBuf>,
) -> Result<u64, Box<dyn Error>> {
    let mut reader = sdk.download(obj, download_options).await?;
    let bytes_written: u64 = match output {
        Some(path) => {
            let mut file = fs::File::create(&path).await?;
            copy(&mut reader, &mut file).await?
        }
        None => {
            // Discard, but still track total bytes via a counting sink.
            struct CountingSink(u64);
            impl AsyncWrite for CountingSink {
                fn poll_write(
                    mut self: Pin<&mut Self>,
                    _: &mut Context<'_>,
                    buf: &[u8],
                ) -> Poll<std::io::Result<usize>> {
                    self.0 += buf.len() as u64;
                    Poll::Ready(Ok(buf.len()))
                }
                #[rustfmt::skip]
                fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
                    Poll::Ready(Ok(()))
                }
                fn poll_shutdown(
                    self: Pin<&mut Self>,
                    _: &mut Context<'_>,
                ) -> Poll<std::io::Result<()>> {
                    Poll::Ready(Ok(()))
                }
            }
            let mut sink = CountingSink(0);
            copy(&mut reader, &mut sink).await?;
            sink.0
        }
    };
    Ok(bytes_written)
}

async fn download_only(
    sdk: Sdk,
    object_key: Hash256,
    mut download_options: DownloadOptions,
    output: Option<PathBuf>,
    shard_failures_report: Option<PathBuf>,
    continue_on_slab_failure: bool,
    profile: &str,
) -> Result<(), Box<dyn Error>> {
    download_options = download_options.with_continue_on_slab_failure(continue_on_slab_failure);
    let obj = sdk.object(&object_key).await?;
    println!("{:<15}{}", "Size:", format_bytes(obj.size()));
    println!("{:<15}{}", "Encoded:", format_bytes(obj.encoded_size()));

    let shards_succeeded = Arc::new(AtomicUsize::new(0));
    let shards_succeeded_cb = shards_succeeded.clone();
    let download_hosts: HostStats = Arc::new(Mutex::new(HashMap::new()));
    let download_hosts_cb = download_hosts.clone();
    download_options = download_options.on_shard_downloaded(move |p| {
        shards_succeeded_cb.fetch_add(1, Ordering::Relaxed);
        record_shard(
            &download_hosts_cb,
            p.host_key.to_string(),
            p.shard_size as u64,
            p.elapsed,
        );
    });

    let failures: Arc<Mutex<Vec<(Duration, ShardFailure)>>> = Arc::new(Mutex::new(Vec::new()));
    let slab_failures: Arc<Mutex<Vec<SlabFailure>>> = Arc::new(Mutex::new(Vec::new()));
    let download_start_marker = Instant::now();
    if shard_failures_report.is_some() {
        let failures_cb = failures.clone();
        download_options = download_options.on_shard_failed(move |f: ShardFailure| {
            failures_cb
                .lock()
                .unwrap()
                .push((download_start_marker.elapsed(), f));
        });
        let slab_failures_cb = slab_failures.clone();
        download_options = download_options.on_slab_failed(move |f: SlabFailure| {
            slab_failures_cb.lock().unwrap().push(f);
        });
    }

    let total_slabs = obj.slabs().len();
    let download_progress = progress_bar(obj.size(), "download");
    let started_at = Utc::now();
    let start = Instant::now();
    let result = run_download_body(&sdk, &obj, download_options, output).await;
    let finished_at = Utc::now();
    let download_duration = start.elapsed();
    download_progress.finish();

    let (aborted, bytes_written) = match &result {
        Ok(n) => (false, *n),
        Err(_) => (true, 0),
    };
    let download_completed = !aborted && bytes_written == obj.size();
    let mut download_error = result.as_ref().err().map(|e| e.to_string());
    if !aborted && !download_completed {
        download_error = Some(format!(
            "downloaded {bytes_written} bytes, expected {} -- treat as a failed run",
            obj.size()
        ));
    }

    if download_error.is_none() {
        println!("\nDownload");
        println!("  {:<15}{:?}", "Elapsed:", download_duration);
        println!(
            "  {:<15}{}",
            "Rate:",
            format_bitrate(obj.size(), download_duration)
        );
        if continue_on_slab_failure {
            let failed = slab_failures
                .lock()
                .unwrap()
                .iter()
                .map(|f| f.slab_index)
                .collect::<std::collections::HashSet<_>>()
                .len();
            println!(
                "  {:<15}{} of {} slabs failed (continue-on-slab-failure mode: failed slabs are zero-filled, not real data)",
                "Slabs:", failed, total_slabs
            );
        }
        print_host_summary("Download", &download_hosts);
    }

    if let Some(path) = shard_failures_report {
        // The report is written on every outcome, including an abort. An
        // abort used to look like a clean run (zero events). `valid` and
        // the process status both say otherwise.
        finish_probe(
            &path,
            &failures,
            &slab_failures,
            download_duration,
            total_slabs,
            &ProbeContext {
                started_at,
                finished_at,
                aborted,
                download_completed,
                shards_succeeded: shards_succeeded.load(Ordering::Relaxed),
                object_key: object_key.to_string(),
                profile: profile.to_string(),
            },
            download_error.as_deref(),
        )?;
        return Ok(());
    }
    match download_error {
        Some(error) => Err(error.into()),
        None => Ok(()),
    }
}

async fn run_benchmark(
    sdk: Sdk,
    size: usize,
    mut upload_options: UploadOptions,
    mut download_options: DownloadOptions,
    host_summary: bool,
    shard_failures_report: Option<PathBuf>,
    profile: &str,
) -> Result<(), Box<dyn Error>> {
    let seed: u64 = rand::random();
    let reader = SeededReader::new(seed, size);

    let encoded_size = tessera_storage::encoded_size(
        size as u64,
        upload_options.data_shards,
        upload_options.parity_shards,
    );

    let upload_progress = progress_bar(size as u64, "upload  ");
    upload_progress.set_message("upload");
    let upload_progress_cb = upload_progress.clone();
    let encoded_uploaded = Arc::new(AtomicU64::new(0));
    let unencoded_size = size as u64;
    let upload_hosts: HostStats = Arc::new(Mutex::new(HashMap::new()));
    let upload_hosts_cb = upload_hosts.clone();
    upload_options = upload_options.on_shard_uploaded(move |p| {
        let encoded = encoded_uploaded.fetch_add(p.shard_size as u64, Ordering::Relaxed)
            + p.shard_size as u64;
        let unencoded = (encoded as u128 * unencoded_size as u128 / encoded_size as u128) as u64;
        upload_progress_cb.set_position(unencoded);
        record_shard(
            &upload_hosts_cb,
            p.host_key.to_string(),
            p.shard_size as u64,
            p.elapsed,
        );
    });
    let start = Instant::now();
    let obj = sdk
        .upload(Object::default(), reader, upload_options)
        .await
        .map_err(|e| -> Box<dyn Error> { e.into() })?;
    let upload_duration = start.elapsed();
    upload_progress.finish();

    let shards_succeeded = Arc::new(AtomicUsize::new(0));
    let shards_succeeded_cb = shards_succeeded.clone();
    let download_hosts: HostStats = Arc::new(Mutex::new(HashMap::new()));
    let download_hosts_cb = download_hosts.clone();
    download_options = download_options.on_shard_downloaded(move |p| {
        shards_succeeded_cb.fetch_add(1, Ordering::Relaxed);
        record_shard(
            &download_hosts_cb,
            p.host_key.to_string(),
            p.shard_size as u64,
            p.elapsed,
        );
    });

    // Every failed shard read during the download, timestamped relative to
    // download start so events can be bucketed into funding-cycle windows.
    let failures: Arc<Mutex<Vec<(Duration, ShardFailure)>>> = Arc::new(Mutex::new(Vec::new()));
    let download_start_marker = Instant::now();
    if shard_failures_report.is_some() {
        let failures_cb = failures.clone();
        download_options = download_options.on_shard_failed(move |f: ShardFailure| {
            failures_cb
                .lock()
                .unwrap()
                .push((download_start_marker.elapsed(), f));
        });
    }

    let download_progress = progress_bar(size as u64, "download");
    let mut verifier = SeededVerifier::new(seed, size, download_progress.clone());
    let started_at = Utc::now();
    let start = Instant::now();
    let download_result = sdk.download(&obj, download_options).await;
    let download_error = match download_result {
        Ok(mut reader) => copy(&mut reader, &mut verifier)
            .await
            .err()
            .map(|e| format!("failed to copy data: {e}")),
        Err(e) => Some(format!("failed to start download: {e}")),
    };
    let finished_at = Utc::now();
    let download_duration = start.elapsed();
    download_progress.finish();

    if download_error.is_none() {
        println!("\n{:<15}{}", "Size:", format_bytes(obj.size()));
        println!("{:<15}{}", "Encoded:", format_bytes(obj.encoded_size()));
        println!("\nUpload");
        println!("  {:<15}{:?}", "Elapsed:", upload_duration);
        println!(
            "  {:<15}{}",
            "Rate:",
            format_bitrate(obj.size(), upload_duration)
        );
        println!(
            "  {:<15}{}",
            "Encoded Rate:",
            format_bitrate(obj.encoded_size(), upload_duration)
        );

        println!("\nDownload");
        println!("  {:<15}{:?}", "Elapsed:", download_duration);
        println!("  {:<15}{:?}", "TTFB:", verifier.ttfb().unwrap_or_default());
        println!(
            "  {:<15}{}",
            "Rate:",
            format_bitrate(obj.size(), download_duration)
        );
        println!(
            "  {:<15}{:?}",
            "Max latency:",
            verifier.gap_max().unwrap_or_default()
        );

        if host_summary {
            print_host_summary("Upload", &upload_hosts);
            print_host_summary("Download", &download_hosts);
        }
    }

    if let Some(path) = shard_failures_report {
        let no_slab_failures: Arc<Mutex<Vec<SlabFailure>>> = Arc::new(Mutex::new(Vec::new()));
        let aborted = download_error.is_some();
        finish_probe(
            &path,
            &failures,
            &no_slab_failures,
            download_duration,
            obj.slabs().len(),
            &ProbeContext {
                started_at,
                finished_at,
                aborted,
                download_completed: !aborted,
                shards_succeeded: shards_succeeded.load(Ordering::Relaxed),
                object_key: obj.id().to_string(),
                profile: profile.to_string(),
            },
            download_error.as_deref(),
        )?;
        return Ok(());
    }
    match download_error {
        Some(error) => Err(error.into()),
        None => Ok(()),
    }
}

/// Two-minute window used to bucket failure events. Cycle 0 is the first
/// two minutes of the download.
const FUNDING_CYCLE: Duration = Duration::from_secs(120);

/// Report schema written by this binary. Reports without this version are
/// an older shape that counted every failure as a refusal.
const SHARD_FAILURES_SCHEMA_VERSION: u32 = 2;

/// Shard reads required per slab before the sample covers the object.
/// A standard slab needs 10 successes; fewer attempts than `total_slabs`
/// times this means the run stopped before every slab was tried.
const MIN_SHARDS_PER_SLAB: usize = 10;

/// Transport failures at or above this percent of attempts mean the run
/// measured connectivity, not account balances.
const MAX_TRANSPORT_FAILURE_PERCENT: u8 = 5;

/// Timestamps bound the download itself. `aborted` means the read returned
/// an error. `download_completed` means every object byte was read.
/// `profile` is the CLI profile name, never the app key.
struct ProbeContext {
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    aborted: bool,
    download_completed: bool,
    shards_succeeded: usize,
    object_key: String,
    profile: String,
}

fn required_shard_attempts(total_slabs: usize) -> usize {
    total_slabs.saturating_mul(MIN_SHARDS_PER_SLAB)
}

/// Commit baked in at build time. Missing or blank means the report omits it.
fn sdk_commit_from(raw: Option<&str>) -> Option<String> {
    let commit = raw?.trim();
    if commit.is_empty() {
        None
    } else {
        Some(commit.to_string())
    }
}

fn sdk_commit() -> Option<String> {
    sdk_commit_from(option_env!("TESSERA_SDK_GIT_COMMIT"))
}

fn rfc3339_utc(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn too_many_transport(transport: usize, attempted: usize) -> bool {
    attempted > 0
        && transport.saturating_mul(100)
            >= attempted.saturating_mul(MAX_TRANSPORT_FAILURE_PERCENT as usize)
}

fn validity_reasons(
    aborted: bool,
    download_completed: bool,
    attempted: usize,
    transport: usize,
    failed_slabs: usize,
    total_slabs: usize,
) -> Vec<String> {
    let mut reasons = Vec::new();
    if aborted {
        reasons.push("aborted".to_string());
    }
    if !download_completed {
        reasons.push("incomplete".to_string());
    }
    if failed_slabs > 0 {
        reasons.push("failed_slabs".to_string());
    }
    if too_many_transport(transport, attempted) {
        reasons.push("too_many_transport_errors".to_string());
    }
    if attempted < required_shard_attempts(total_slabs) {
        reasons.push("too_few_shards_attempted".to_string());
    }
    reasons
}

#[derive(Serialize, Deserialize)]
struct ShardFailureEvent {
    host_key: String,
    shard_index: usize,
    slab_index: usize,
    since_download_start_ms: u128,
    funding_cycle: u64,
    elapsed_ms: u128,
    error: String,
    kind: ShardFailureKind,
}

#[derive(Serialize, Deserialize)]
struct CycleBucket {
    funding_cycle: u64,
    refusal_count: usize,
    distinct_hosts_refused: usize,
}

#[derive(Serialize, Deserialize, Clone, Default)]
struct FailureCounts {
    out_of_funds: usize,
    transport: usize,
    host_refused_other: usize,
    unknown: usize,
}

impl FailureCounts {
    fn add(&mut self, kind: ShardFailureKind) {
        match kind {
            ShardFailureKind::OutOfFunds => self.out_of_funds += 1,
            ShardFailureKind::Transport => self.transport += 1,
            ShardFailureKind::HostRefusedOther => self.host_refused_other += 1,
            ShardFailureKind::Unknown => self.unknown += 1,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct HostFailureCounts {
    host_key: String,
    #[serde(flatten)]
    counts: FailureCounts,
}

#[derive(Serialize, Deserialize)]
struct ValidityLimits {
    /// `total_slabs * min_shards_per_slab` for this object.
    min_shards_attempted: usize,
    min_shards_per_slab: usize,
    max_transport_failure_percent: u8,
}

#[derive(Serialize, Deserialize)]
struct ShardFailuresReport {
    download_duration_ms: u128,
    total_refusals: usize,
    distinct_hosts_refused: usize,
    /// The highest number of failures of any kind in one slab.
    /// [`ShardFailuresReport::peak_fund_refusals_per_slab`] is the funding
    /// signal; this field still counts transport errors and every other
    /// failure.
    peak_refusals_per_slab: usize,
    /// slab_index of the slab that hit peak_refusals_per_slab (first one,
    /// if tied).
    peak_slab_index: Option<usize>,
    /// Failures of every kind, bucketed into 2-minute windows measured
    /// from download start. Cycle 0 is the first two minutes.
    cycle_buckets: Vec<CycleBucket>,
    events: Vec<ShardFailureEvent>,
    /// Total slabs in the object, from the object's own manifest.
    total_slabs: usize,
    /// Slab indices that could not reach their minimum shard count.
    /// Empty unless `--continue-on-slab-failure` was set, because without
    /// it the run stops at the first such slab.
    failed_slabs: Vec<usize>,
    schema_version: u32,
    /// UTC start of this download.
    started_at: String,
    /// UTC end of this download.
    finished_at: String,
    object_key: String,
    download_completed: bool,
    /// False when the run was aborted or incomplete, any slab failed,
    /// transport failures were at least [`MAX_TRANSPORT_FAILURE_PERCENT`]
    /// percent of attempts, or attempts were below 10 per slab.
    valid: bool,
    /// `0` when `valid` is true, `1` otherwise. With a report requested,
    /// the process exits with this status.
    exit_code: u8,
    invalid_reasons: Vec<String>,
    /// CLI profile name. The app key is not included.
    profile: String,
    /// `git rev-parse HEAD` from the build, when git was available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sdk_commit: Option<String>,
    shards_attempted: usize,
    shards_succeeded: usize,
    failure_counts: FailureCounts,
    fund_refusals_total: usize,
    /// Highest number of [`ShardFailureKind::OutOfFunds`] failures in one
    /// slab. This is the only peak a funding decision should read, and
    /// only when [`ShardFailuresReport::valid`] is true.
    peak_fund_refusals_per_slab: usize,
    peak_fund_slab_index: Option<usize>,
    per_host: Vec<HostFailureCounts>,
    limits: ValidityLimits,
}

fn write_shard_failures_report(
    path: &std::path::Path,
    failures: &Arc<Mutex<Vec<(Duration, ShardFailure)>>>,
    slab_failures: &Arc<Mutex<Vec<SlabFailure>>>,
    download_duration: Duration,
    total_slabs: usize,
    ctx: &ProbeContext,
) -> Result<ShardFailuresReport, Box<dyn Error>> {
    let failures = failures.lock().unwrap();

    let mut per_slab: HashMap<usize, usize> = HashMap::new();
    let mut per_slab_funds: HashMap<usize, usize> = HashMap::new();
    let mut per_cycle: BTreeMap<u64, (usize, std::collections::HashSet<String>)> = BTreeMap::new();
    let mut distinct_hosts: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut per_host: BTreeMap<String, FailureCounts> = BTreeMap::new();
    let mut failure_counts = FailureCounts::default();
    let mut events = Vec::with_capacity(failures.len());

    for (since_start, failure) in failures.iter() {
        let cycle = since_start.as_secs() / FUNDING_CYCLE.as_secs();
        *per_slab.entry(failure.slab_index).or_default() += 1;
        if failure.kind == ShardFailureKind::OutOfFunds {
            *per_slab_funds.entry(failure.slab_index).or_default() += 1;
        }
        let entry = per_cycle.entry(cycle).or_default();
        entry.0 += 1;
        let host_key = failure.host_key.to_string();
        entry.1.insert(host_key.clone());
        distinct_hosts.insert(host_key.clone());
        failure_counts.add(failure.kind);
        per_host
            .entry(host_key.clone())
            .or_default()
            .add(failure.kind);
        events.push(ShardFailureEvent {
            host_key,
            shard_index: failure.shard_index,
            slab_index: failure.slab_index,
            since_download_start_ms: since_start.as_millis(),
            funding_cycle: cycle,
            elapsed_ms: failure.elapsed.as_millis(),
            error: failure.error.clone(),
            kind: failure.kind,
        });
    }

    let (peak_slab_index, peak_refusals_per_slab) = per_slab
        .iter()
        .max_by_key(|(_, count)| **count)
        .map(|(slab, count)| (Some(*slab), *count))
        .unwrap_or((None, 0));
    let (peak_fund_slab_index, peak_fund_refusals_per_slab) = per_slab_funds
        .iter()
        .max_by_key(|(_, count)| **count)
        .map(|(slab, count)| (Some(*slab), *count))
        .unwrap_or((None, 0));

    let cycle_buckets = per_cycle
        .into_iter()
        .map(|(funding_cycle, (refusal_count, hosts))| CycleBucket {
            funding_cycle,
            refusal_count,
            distinct_hosts_refused: hosts.len(),
        })
        .collect();

    let download_completed = ctx.download_completed && !ctx.aborted;
    let shards_attempted = ctx.shards_succeeded.saturating_add(failures.len());
    let failed_slabs = {
        let mut v: Vec<usize> = slab_failures
            .lock()
            .unwrap()
            .iter()
            .map(|f| f.slab_index)
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();
        v.sort_unstable();
        v
    };
    let invalid_reasons = validity_reasons(
        ctx.aborted,
        download_completed,
        shards_attempted,
        failure_counts.transport,
        failed_slabs.len(),
        total_slabs,
    );
    let valid = invalid_reasons.is_empty();

    let report = ShardFailuresReport {
        download_duration_ms: download_duration.as_millis(),
        total_refusals: events.len(),
        distinct_hosts_refused: distinct_hosts.len(),
        peak_refusals_per_slab,
        peak_slab_index,
        cycle_buckets,
        events,
        total_slabs,
        failed_slabs,
        schema_version: SHARD_FAILURES_SCHEMA_VERSION,
        started_at: rfc3339_utc(ctx.started_at),
        finished_at: rfc3339_utc(ctx.finished_at),
        object_key: ctx.object_key.clone(),
        download_completed,
        valid,
        exit_code: u8::from(!valid),
        invalid_reasons,
        profile: ctx.profile.clone(),
        sdk_commit: sdk_commit(),
        shards_attempted,
        shards_succeeded: ctx.shards_succeeded,
        fund_refusals_total: failure_counts.out_of_funds,
        peak_fund_refusals_per_slab,
        peak_fund_slab_index,
        per_host: per_host
            .into_iter()
            .map(|(host_key, counts)| HostFailureCounts { host_key, counts })
            .collect(),
        limits: ValidityLimits {
            min_shards_attempted: required_shard_attempts(total_slabs),
            min_shards_per_slab: MIN_SHARDS_PER_SLAB,
            max_transport_failure_percent: MAX_TRANSPORT_FAILURE_PERCENT,
        },
        failure_counts,
    };

    let json = serde_json::to_string_pretty(&report)?;
    std::fs::write(path, json)?;
    Ok(report)
}

/// Writes the report, then fails the process when the download failed or
/// the report is not valid for a funding decision.
fn finish_probe(
    path: &std::path::Path,
    failures: &Arc<Mutex<Vec<(Duration, ShardFailure)>>>,
    slab_failures: &Arc<Mutex<Vec<SlabFailure>>>,
    download_duration: Duration,
    total_slabs: usize,
    ctx: &ProbeContext,
    download_error: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    let report = write_shard_failures_report(
        path,
        failures,
        slab_failures,
        download_duration,
        total_slabs,
        ctx,
    )?;
    println!("\nShard failures report written to {}", path.display());
    probe_decision(path, &report, download_error)
}

fn probe_decision(
    path: &std::path::Path,
    report: &ShardFailuresReport,
    download_error: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    if let Some(error) = download_error {
        let extra = if report.invalid_reasons.is_empty() {
            String::new()
        } else {
            format!(
                "; shard-failure report at {} is not a funding signal ({})",
                path.display(),
                report.invalid_reasons.join(", ")
            )
        };
        return Err(format!("{error}{extra}").into());
    }
    if !report.valid {
        return Err(format!(
            "shard-failure report at {} is not valid for a funding decision ({})",
            path.display(),
            report.invalid_reasons.join(", ")
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod shard_failures_report_tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn peak_and_cycle_bucketing() {
        let failures = Arc::new(Mutex::new(vec![
            // cycle 0 (0-120s): slab 0 refused by 2 different hosts
            (
                Duration::from_secs(10),
                ShardFailure {
                    host_key: sia_core::signing::PrivateKey::from_seed(&[1; 32]).public_key(),
                    shard_index: 3,
                    slab_index: 0,
                    elapsed: Duration::from_millis(50),
                    error: "insufficient funds".to_string(),
                    kind: ShardFailureKind::OutOfFunds,
                },
            ),
            (
                Duration::from_secs(20),
                ShardFailure {
                    host_key: sia_core::signing::PrivateKey::from_seed(&[2; 32]).public_key(),
                    shard_index: 7,
                    slab_index: 0,
                    elapsed: Duration::from_millis(60),
                    error: "insufficient funds".to_string(),
                    kind: ShardFailureKind::OutOfFunds,
                },
            ),
            // cycle 1 (120-240s): slab 1 refused by 3 different hosts --
            // this is the real peak (3 > 2).
            (
                Duration::from_secs(125),
                ShardFailure {
                    host_key: sia_core::signing::PrivateKey::from_seed(&[3; 32]).public_key(),
                    shard_index: 1,
                    slab_index: 1,
                    elapsed: Duration::from_millis(40),
                    error: "insufficient funds".to_string(),
                    kind: ShardFailureKind::OutOfFunds,
                },
            ),
            (
                Duration::from_secs(130),
                ShardFailure {
                    host_key: sia_core::signing::PrivateKey::from_seed(&[4; 32]).public_key(),
                    shard_index: 2,
                    slab_index: 1,
                    elapsed: Duration::from_millis(45),
                    error: "insufficient funds".to_string(),
                    kind: ShardFailureKind::OutOfFunds,
                },
            ),
            (
                Duration::from_secs(135),
                ShardFailure {
                    // same host as cycle 0's first failure -- distinct-host
                    // counting must still be correct per-cycle, not just
                    // globally.
                    host_key: sia_core::signing::PrivateKey::from_seed(&[1; 32]).public_key(),
                    shard_index: 4,
                    slab_index: 1,
                    elapsed: Duration::from_millis(55),
                    error: "insufficient funds".to_string(),
                    kind: ShardFailureKind::OutOfFunds,
                },
            ),
        ]));

        let path = temp_report_path("peak");
        let no_slab_failures: Arc<Mutex<Vec<SlabFailure>>> = Arc::new(Mutex::new(Vec::new()));
        let report = write_shard_failures_report(
            &path,
            &failures,
            &no_slab_failures,
            Duration::from_secs(300),
            4,
            &completed_context(40),
        )
        .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).ok();
        let from_json: ShardFailuresReport = serde_json::from_str(&text).unwrap();
        assert_eq!(from_json.schema_version, report.schema_version);
        assert_eq!(
            from_json.peak_fund_refusals_per_slab,
            report.peak_fund_refusals_per_slab
        );
        assert!(report.valid, "{:?}", report.invalid_reasons);

        assert_eq!(report.total_refusals, 5);
        assert_eq!(
            report.distinct_hosts_refused, 4,
            "hosts seeded 1,2,3,4 -- host 1 repeats"
        );
        assert_eq!(
            report.peak_refusals_per_slab, 3,
            "slab 1 has 3 refusals, slab 0 has 2 -- peak must be 3"
        );
        assert_eq!(report.peak_slab_index, Some(1));
        assert_eq!(
            report.cycle_buckets.len(),
            2,
            "events fall in cycle 0 and cycle 1 only"
        );
        assert_eq!(report.cycle_buckets[0].funding_cycle, 0);
        assert_eq!(report.cycle_buckets[0].refusal_count, 2);
        assert_eq!(report.cycle_buckets[0].distinct_hosts_refused, 2);
        assert_eq!(report.cycle_buckets[1].funding_cycle, 1);
        assert_eq!(report.cycle_buckets[1].refusal_count, 3);
        assert_eq!(
            report.cycle_buckets[1].distinct_hosts_refused, 3,
            "cycle 1 has 3 events but host [1;32] repeats cycle 0's host -- within cycle 1 itself all 3 hosts (3,4,1) are distinct"
        );
        assert_eq!(report.peak_fund_refusals_per_slab, 3);
        assert_eq!(report.peak_fund_slab_index, Some(1));
        assert_eq!(report.fund_refusals_total, 5);
        assert_eq!(report.failure_counts.out_of_funds, 5);
        assert_eq!(report.failure_counts.transport, 0);
        assert_eq!(report.schema_version, SHARD_FAILURES_SCHEMA_VERSION);
        assert!(report.started_at.ends_with('Z'), "{}", report.started_at);
        assert!(report.finished_at.ends_with('Z'), "{}", report.finished_at);
        assert_eq!(report.limits.min_shards_attempted, 40);
        assert_eq!(report.limits.min_shards_per_slab, MIN_SHARDS_PER_SLAB);
        assert_eq!(report.exit_code, 0);
        assert_eq!(report.profile, "probe");
        assert_eq!(
            report.limits.max_transport_failure_percent,
            MAX_TRANSPORT_FAILURE_PERCENT
        );
    }

    #[test]
    fn recorded_transport_errors_do_not_count_as_fund_refusals() {
        // Three connectivity failures, the shape of a recorded probe run
        // whose every event was "no endpoint". They must not move the
        // funding peak.
        let recorded = "rhp4 error: transport error: no endpoint";
        let failures = Arc::new(Mutex::new(vec![
            failure(1, 0, ShardFailureKind::Transport, recorded, 10),
            failure(1, 1, ShardFailureKind::Transport, recorded, 20),
            failure(1, 2, ShardFailureKind::Transport, recorded, 30),
        ]));
        let report = write_completed(&failures, 12_000, 8, &[]).unwrap();
        assert_eq!(report.total_refusals, 3);
        assert_eq!(report.peak_refusals_per_slab, 1);
        assert_eq!(report.peak_fund_refusals_per_slab, 0);
        assert_eq!(report.fund_refusals_total, 0);
        assert_eq!(report.failure_counts.transport, 3);
        assert_eq!(report.per_host.len(), 1);
        assert_eq!(report.per_host[0].counts.transport, 3);
        assert_eq!(report.per_host[0].counts.out_of_funds, 0);
        assert!(report.valid, "{:?}", report.invalid_reasons);
        assert!(report.download_completed);
        probe_decision(std::path::Path::new("report.json"), &report, None).unwrap();
    }

    #[test]
    fn only_out_of_funds_counts_toward_the_funding_peak() {
        let failures = Arc::new(Mutex::new(vec![
            failure(
                1,
                4,
                ShardFailureKind::OutOfFunds,
                "not enough funds (5)",
                1,
            ),
            failure(
                2,
                4,
                ShardFailureKind::OutOfFunds,
                "not enough funds (5)",
                2,
            ),
            failure(
                3,
                4,
                ShardFailureKind::Transport,
                "rhp4 error: RHP error: transport error: no endpoint",
                3,
            ),
            failure(
                4,
                4,
                ShardFailureKind::HostRefusedOther,
                "sector not found (2)",
                4,
            ),
            failure(
                5,
                4,
                ShardFailureKind::Unknown,
                "proof validation failed",
                5,
            ),
        ]));
        let report = write_completed(&failures, 100, 1, &[]).unwrap();
        assert_eq!(report.peak_refusals_per_slab, 5);
        assert_eq!(report.peak_fund_refusals_per_slab, 2);
        assert_eq!(report.peak_fund_slab_index, Some(4));
        assert_eq!(report.fund_refusals_total, 2);
        assert_eq!(report.failure_counts.transport, 1);
        assert_eq!(report.failure_counts.host_refused_other, 1);
        assert_eq!(report.failure_counts.unknown, 1);
        assert_eq!(report.per_host.len(), 5);
        assert!(report.valid, "{:?}", report.invalid_reasons);
    }

    #[test]
    fn aborted_download_with_no_failures_is_not_valid() {
        let failures = Arc::new(Mutex::new(Vec::new()));
        let mut ctx = completed_context(0);
        ctx.aborted = true;
        ctx.download_completed = false;
        let path = temp_report_path("aborted");
        let report = write_shard_failures_report(
            &path,
            &failures,
            &Arc::new(Mutex::new(Vec::new())),
            Duration::from_secs(3),
            1280,
            &ctx,
        )
        .unwrap();
        std::fs::remove_file(&path).ok();
        assert_eq!(report.peak_refusals_per_slab, 0);
        assert_eq!(report.peak_fund_refusals_per_slab, 0);
        assert!(!report.download_completed);
        assert!(!report.valid);
        assert!(report.invalid_reasons.iter().any(|r| r == "aborted"));
        assert!(report.invalid_reasons.iter().any(|r| r == "incomplete"));
        assert!(
            report
                .invalid_reasons
                .iter()
                .any(|r| r == "too_few_shards_attempted")
        );
        let err = probe_decision(&path, &report, Some("download failed: connection closed"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("download failed"), "{err}");
        assert!(err.contains("aborted"), "{err}");
    }

    #[test]
    fn aborted_download_with_fund_refusals_stays_invalid() {
        let failures = Arc::new(Mutex::new(vec![
            failure(
                1,
                0,
                ShardFailureKind::OutOfFunds,
                "not enough funds (5)",
                1,
            ),
            failure(
                2,
                0,
                ShardFailureKind::OutOfFunds,
                "not enough funds (5)",
                2,
            ),
        ]));
        let mut ctx = completed_context(40);
        ctx.aborted = true;
        ctx.download_completed = false;
        let path = temp_report_path("aborted-funds");
        let report = write_shard_failures_report(
            &path,
            &failures,
            &Arc::new(Mutex::new(Vec::new())),
            Duration::from_secs(8),
            10,
            &ctx,
        )
        .unwrap();
        std::fs::remove_file(&path).ok();
        assert_eq!(report.peak_fund_refusals_per_slab, 2);
        assert!(!report.valid);
        assert!(report.invalid_reasons.iter().any(|r| r == "aborted"));
        assert!(probe_decision(&path, &report, None).is_err());
    }

    #[test]
    fn transport_share_boundary() {
        let four = repeat_transport(4);
        let under = write_completed(&four, 96, 1, &[]).unwrap();
        assert_eq!(under.shards_attempted, 100);
        assert_eq!(under.failure_counts.transport, 4);
        assert!(under.valid, "{:?}", under.invalid_reasons);

        let five = repeat_transport(5);
        let at_limit = write_completed(&five, 95, 1, &[]).unwrap();
        assert_eq!(at_limit.shards_attempted, 100);
        assert!(!at_limit.valid);
        assert!(
            at_limit
                .invalid_reasons
                .iter()
                .any(|r| r == "too_many_transport_errors")
        );
        assert!(probe_decision(std::path::Path::new("report.json"), &at_limit, None).is_err());
    }

    #[test]
    fn shard_attempt_floor_is_ten_per_slab() {
        let none = Arc::new(Mutex::new(Vec::new()));
        // Eight slabs need 80 attempts. Thirty attempts is only a few slabs.
        let partial = write_completed(&none, 30, 8, &[]).unwrap();
        assert_eq!(partial.limits.min_shards_attempted, 80);
        assert!(!partial.valid);
        assert_eq!(partial.exit_code, 1);
        assert!(
            partial
                .invalid_reasons
                .iter()
                .any(|r| r == "too_few_shards_attempted")
        );

        let one_short = write_completed(&none, 79, 8, &[]).unwrap();
        assert!(!one_short.valid);

        let enough = write_completed(&none, 80, 8, &[]).unwrap();
        assert!(enough.valid, "{:?}", enough.invalid_reasons);
        assert_eq!(enough.exit_code, 0);
        assert!(enough.download_completed);
    }

    #[test]
    fn failed_slabs_invalidate_a_finished_run() {
        let failures = Arc::new(Mutex::new(Vec::new()));
        let report = write_completed(&failures, 80, 8, &[3]).unwrap();
        assert_eq!(report.failed_slabs, vec![3]);
        assert!(report.download_completed);
        assert!(!report.valid);
        assert_eq!(report.exit_code, 1);
        assert!(report.invalid_reasons.iter().any(|r| r == "failed_slabs"));
        assert!(probe_decision(std::path::Path::new("report.json"), &report, None).is_err());
    }

    #[test]
    fn json_keeps_the_original_field_names() {
        let failures = Arc::new(Mutex::new(vec![failure(
            1,
            0,
            ShardFailureKind::OutOfFunds,
            "not enough funds (5)",
            1,
        )]));
        let path = temp_report_path("keys");
        let report = write_shard_failures_report(
            &path,
            &failures,
            &Arc::new(Mutex::new(Vec::new())),
            Duration::from_secs(1),
            1,
            &completed_context(10),
        )
        .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).ok();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();

        assert_u64(&value, "download_duration_ms");
        assert_u64(&value, "total_refusals");
        assert_u64(&value, "distinct_hosts_refused");
        assert_u64(&value, "peak_refusals_per_slab");
        assert_u64(&value, "peak_slab_index");
        assert!(value["cycle_buckets"].is_array(), "cycle_buckets");
        assert!(value["events"].is_array(), "events");
        assert_u64(&value, "total_slabs");
        assert_eq!(value["total_slabs"], 1);
        assert!(value["failed_slabs"].is_array(), "failed_slabs");
        assert_eq!(value["failed_slabs"], serde_json::json!([]));
        assert_u64(&value, "schema_version");
        assert_eq!(value["schema_version"], 2);
        assert!(value["started_at"].is_string(), "started_at");
        assert!(value["finished_at"].is_string(), "finished_at");
        assert!(value["object_key"].is_string(), "object_key");
        assert_eq!(value["object_key"], "abc");
        assert!(
            value["download_completed"].is_boolean(),
            "download_completed"
        );
        assert_eq!(value["download_completed"], true);
        assert!(value["valid"].is_boolean(), "valid");
        assert_eq!(value["valid"], true);
        assert!(report.valid);
        assert_eq!(value["exit_code"], 0);
        assert!(value["invalid_reasons"].is_array(), "invalid_reasons");
        assert_eq!(value["invalid_reasons"], serde_json::json!([]));
        assert!(value["profile"].is_string(), "profile");
        assert_eq!(value["profile"], "probe");
        assert!(value.get("app_key").is_none());
        match value.get("sdk_commit") {
            None => assert!(report.sdk_commit.is_none()),
            Some(commit) => {
                let text = commit.as_str().expect("sdk_commit is a string");
                assert!(!text.is_empty());
                assert!(text.chars().all(|c| c.is_ascii_hexdigit()), "{text}");
            }
        }
        assert_u64(&value, "shards_attempted");
        assert_u64(&value, "shards_succeeded");
        assert_u64(&value, "fund_refusals_total");
        assert_u64(&value, "peak_fund_refusals_per_slab");
        assert_u64(&value, "peak_fund_slab_index");
        for key in ["out_of_funds", "transport", "host_refused_other", "unknown"] {
            assert!(value["failure_counts"][key].is_u64(), "{key}");
        }
        assert!(value["per_host"].is_array(), "per_host");
        assert!(value["per_host"][0]["host_key"].is_string());
        assert!(value["per_host"][0]["transport"].is_u64());
        assert!(value["per_host"][0].get("counts").is_none());
        assert_u64(&value["limits"], "min_shards_attempted");
        assert_eq!(value["limits"]["min_shards_per_slab"], MIN_SHARDS_PER_SLAB);
        assert_u64(&value["limits"], "max_transport_failure_percent");

        let event = &value["events"][0];
        assert!(event["host_key"].is_string(), "host_key");
        assert_u64(event, "shard_index");
        assert_u64(event, "slab_index");
        assert_u64(event, "since_download_start_ms");
        assert_u64(event, "funding_cycle");
        assert_u64(event, "elapsed_ms");
        assert_eq!(event["error"], "not enough funds (5)");
        assert_eq!(event["kind"], "out_of_funds");
        let bucket = &value["cycle_buckets"][0];
        assert_u64(bucket, "funding_cycle");
        assert_u64(bucket, "refusal_count");
        assert_u64(bucket, "distinct_hosts_refused");
    }

    #[test]
    fn sdk_commit_is_omitted_when_the_build_has_none() {
        assert_eq!(sdk_commit_from(None), None);
        assert_eq!(sdk_commit_from(Some("")), None);
        assert_eq!(sdk_commit_from(Some("   ")), None);
        assert_eq!(
            sdk_commit_from(Some("0123abcd")),
            Some("0123abcd".to_string())
        );
    }

    #[test]
    fn profile_label_is_recorded_without_a_secret() {
        let mut ctx = completed_context(10);
        ctx.profile = "acct-label".to_string();
        let path = temp_report_path("profile");
        let report = write_shard_failures_report(
            &path,
            &Arc::new(Mutex::new(Vec::new())),
            &Arc::new(Mutex::new(Vec::new())),
            Duration::from_secs(1),
            1,
            &ctx,
        )
        .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).ok();
        assert_eq!(report.profile, "acct-label");
        assert!(report.valid, "{:?}", report.invalid_reasons);
        assert!(!text.contains("app_key"));
        assert!(!text.contains("acct-label-secret"));
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["profile"], "acct-label");
    }

    fn host_key(seed: u8) -> sia_core::signing::PublicKey {
        sia_core::signing::PrivateKey::from_seed(&[seed; 32]).public_key()
    }

    fn failure(
        seed: u8,
        slab: usize,
        kind: ShardFailureKind,
        error: &str,
        at_secs: u64,
    ) -> (Duration, ShardFailure) {
        (
            Duration::from_secs(at_secs),
            ShardFailure {
                host_key: host_key(seed),
                shard_index: 0,
                slab_index: slab,
                elapsed: Duration::from_millis(1),
                error: error.to_string(),
                kind,
            },
        )
    }

    fn completed_context(shards_succeeded: usize) -> ProbeContext {
        ProbeContext {
            started_at: Utc.timestamp_opt(1_700_000_000, 0).unwrap(),
            finished_at: Utc.timestamp_opt(1_700_000_010, 0).unwrap(),
            aborted: false,
            download_completed: true,
            shards_succeeded,
            object_key: "abc".to_string(),
            profile: "probe".to_string(),
        }
    }

    fn assert_u64(value: &serde_json::Value, key: &str) {
        assert!(
            value[key].is_u64(),
            "{key} should be a number, got {}",
            value[key]
        );
    }

    fn temp_report_path(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "shard_failures_{label}_{}_{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn write_completed(
        failures: &Arc<Mutex<Vec<(Duration, ShardFailure)>>>,
        shards_succeeded: usize,
        total_slabs: usize,
        failed_slabs: &[usize],
    ) -> Result<ShardFailuresReport, Box<dyn Error>> {
        let path = temp_report_path("case");
        let slabs = Arc::new(Mutex::new(
            failed_slabs
                .iter()
                .map(|slab_index| SlabFailure {
                    slab_index: *slab_index,
                    error: "slab failed".into(),
                })
                .collect(),
        ));
        let report = write_shard_failures_report(
            &path,
            failures,
            &slabs,
            Duration::from_secs(60),
            total_slabs,
            &completed_context(shards_succeeded),
        );
        std::fs::remove_file(&path).ok();
        report
    }

    fn repeat_transport(n: usize) -> Arc<Mutex<Vec<(Duration, ShardFailure)>>> {
        Arc::new(Mutex::new(
            (0..n)
                .map(|i| {
                    failure(
                        (i % 7) as u8 + 1,
                        i,
                        ShardFailureKind::Transport,
                        "rhp4 error: transport error: no endpoint",
                        i as u64,
                    )
                })
                .collect(),
        ))
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    // Write RUST_LOG output to a timestamped file instead of the terminal
    // so it doesn't interleave with the progress bars.
    let log_path = format!(
        "benchmark-{}.log",
        chrono::Local::now().format("%Y%m%dT%H%M%S")
    );
    let log_file = std::fs::File::create(&log_path)?;
    env_logger::Builder::from_default_env()
        .target(env_logger::Target::Pipe(Box::new(log_file)))
        .init();
    eprintln!("logging to {log_path}");
    let cli = Cli::parse();
    match cli.command {
        Command::Login { indexer, new } => login(&cli.profile, &indexer, new).await,
        Command::Run {
            size,
            warm,
            upload_max_buffered_slabs,
            download_max_buffered_chunks,
            host_summary,
            shard_failures_report,
        } => {
            let sdk = connect(&cli.profile).await?;

            // upload the data to the network
            let upload_options = UploadOptions {
                max_buffered_slabs: upload_max_buffered_slabs,
                ..Default::default()
            };

            let download_options = DownloadOptions {
                max_buffered_chunks: download_max_buffered_chunks,
                ..Default::default()
            };

            if warm {
                let warm_size = size
                    .saturating_div(10)
                    .max(upload_options.optimal_data_size()); // at least a full slab
                warmup(
                    &sdk,
                    warm_size,
                    upload_options.clone(),
                    download_options.clone(),
                )
                .await?;
            }

            run_benchmark(
                sdk,
                size,
                upload_options,
                download_options,
                host_summary,
                shard_failures_report,
                &cli.profile,
            )
            .await
        }
        Command::Download {
            object_key,
            download_max_buffered_chunks,
            output,
            shard_failures_report,
            continue_on_slab_failure,
            initial_inflight,
            min_inflight,
            race_window,
            race_factor,
            overprovision_factor,
            shard_read_timeout_secs,
            initial_chunk_size,
            max_chunk_size,
        } => {
            let sdk = connect(&cli.profile).await?;
            let object_key = Hash256::from_str(object_key.trim())
                .map_err(|e| format!("invalid --object-key: {e}"))?;
            let download_options = DownloadOptions {
                max_buffered_chunks: download_max_buffered_chunks,
                initial_inflight,
                min_inflight,
                race_window,
                race_factor,
                overprovision_factor,
                shard_read_timeout: shard_read_timeout_secs.map(Duration::from_secs),
                initial_chunk_size,
                max_chunk_size,
                ..Default::default()
            };
            download_only(
                sdk,
                object_key,
                download_options,
                output,
                shard_failures_report,
                continue_on_slab_failure,
                &cli.profile,
            )
            .await
        }
        Command::Profiles => list_profiles().await,
    }
}
