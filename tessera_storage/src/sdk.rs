#[cfg(feature = "fs")]
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::{DateTime, Utc};
use log::debug;
use reqwest::IntoUrl;
use sia_core::types::Hash256;
use thiserror::Error;
use tokio::io::AsyncRead;
use url::Url;

use crate::app_client::{self, SlabPinParams};
use crate::hooks::{self, AgentHooks, UploadCompleteEvent, WriteFailedEvent, WriteFailureStage};
use crate::hosts::Hosts;
use crate::rhp4::{Client, HostEndpoint};
use crate::upload::{PackedUpload, upload_object};
use crate::{
    Account, AppKey, BuilderError, Download, DownloadError, DownloadOptions, Host, HostQuery,
    Object, ObjectEvent, ObjectsCursor, PackedUploadOptions, PinnedSlab, SealedObjectError,
    UploadError, UploadOptions,
};

/// Errors that can occur when using the SDK.
#[derive(Error, Debug)]
pub enum Error {
    /// An error from the indexer API.
    #[error("app error: {0}")]
    App(String),

    /// An error during upload.
    #[error("upload error: {0}")]
    Upload(#[from] UploadError),

    /// An error during download.
    #[error("download error: {0}")]
    Download(#[from] DownloadError),

    /// A TLS connection error.
    #[error("TLS error: {0}")]
    Tls(String),

    /// An error opening or sealing an object.
    #[error("sealed object: {0}")]
    SealedObject(#[from] SealedObjectError),
}

/// The main interface with interacting with the Sia storage network. It provides methods for uploading and downloading objects, as well as managing hosts and account information.
#[derive(Clone)]
pub struct Sdk {
    app_key: Arc<AppKey>,
    api_client: app_client::Client,
    hosts: Hosts,
    // Host list from the most recent upload job's `GET /hosts`.
    // Shared across `Sdk` clones and replaced, not merged, when the
    // next upload job fetches a new list.
    last_write_plate: Arc<std::sync::RwLock<Vec<Host>>>,
    // Optional callbacks set by `with_agent_hooks`.
    hooks: AgentHooks,
}

impl Sdk {
    /// Fetches the full write-path host directory (paginated `GET /hosts`)
    /// and replaces `hosts`'s standing list with it.
    ///
    /// Called only at the start of an upload (`Sdk::upload`,
    /// `Sdk::upload_packed`). Connect, unlock, list, and account do not
    /// fetch it, and downloads use a per-object map instead.
    async fn refresh_hosts(
        app_key: &AppKey,
        api_client: &app_client::Client,
        hosts: &Hosts,
        upload_hosts: &Arc<std::sync::RwLock<Vec<Host>>>,
    ) -> Result<(), app_client::Error> {
        const PAGE_SIZE: usize = 100;
        let mut all_hosts = Vec::new();
        for i in (0..).step_by(PAGE_SIZE) {
            let page = api_client
                .hosts(
                    &app_key.0,
                    HostQuery {
                        offset: Some(i),
                        limit: Some(PAGE_SIZE as u64),
                        ..Default::default()
                    },
                )
                .await?;
            let done = page.len() < PAGE_SIZE;
            all_hosts.extend(page);
            if done {
                break;
            }
        }

        // Keep this response so callers can read it back without another
        // request. Replace the previous job's list.
        *upload_hosts.write().unwrap() = all_hosts.clone();

        let good_for_upload: Vec<_> = all_hosts
            .iter()
            .filter(|h| h.good_for_upload)
            .map(|h| HostEndpoint {
                public_key: h.public_key,
                addresses: h.addresses.clone(),
            })
            .collect();

        debug!(
            "Refreshed hosts: total {}, good for upload {}",
            all_hosts.len(),
            good_for_upload.len()
        );
        hosts.update(all_hosts, true);
        let hosts = hosts.clone();
        maybe_spawn!(async move {
            hosts.warm_connections(good_for_upload).await;
        });
        Ok(())
    }

    /// Creates a new SDK instance.
    pub(crate) async fn new(
        api_client: app_client::Client,
        app_key: Arc<AppKey>,
    ) -> Result<Self, BuilderError> {
        Self::with_backends(api_client, Client::new(), app_key).await
    }

    /// Creates a new SDK instance with the provided backends.
    ///
    /// Does not call `GET /hosts`. The host list stays empty until
    /// `upload` or `upload_packed` fetches it for that job.
    pub(crate) async fn with_backends(
        api_client: app_client::Client,
        transport: Client,
        app_key: Arc<AppKey>,
    ) -> Result<Self, BuilderError> {
        let hosts = Hosts::new(transport);
        Ok(Self {
            app_key,
            api_client,
            hosts,
            last_write_plate: Arc::new(std::sync::RwLock::new(Vec::new())),
            hooks: AgentHooks::default(),
        })
    }

    /// Returns the application key used by the SDK.
    ///
    /// This should be kept secret and secure. Applications
    /// should store it safely.
    pub fn app_key(&self) -> &AppKey {
        &self.app_key
    }

    /// Returns this `Sdk` with the given [AgentHooks] attached. The hooks
    /// report completed uploads and downloads and failed writes. They apply
    /// to this `Sdk` and to clones made from it afterwards, and replace any
    /// hooks attached before.
    ///
    /// ```ignore
    /// let sdk = sdk.with_agent_hooks(
    ///     AgentHooks::new().on_upload_complete(|ev| println!("stored {}", ev.object_id)),
    /// );
    /// ```
    pub fn with_agent_hooks(mut self, hooks: AgentHooks) -> Self {
        self.hooks = hooks;
        self
    }

    /// Returns the host list fetched at the start of the most recent upload job.
    ///
    /// The list is the body of that job's `GET /hosts` and is already in
    /// memory, so this does not send a request. Empty before any upload
    /// has started on this `Sdk`, or if that fetch did not complete.
    pub fn last_write_plate(&self) -> Vec<Host> {
        self.last_write_plate.read().unwrap().clone()
    }

    /// Returns the host list fetched at the start of the most recent upload job.
    ///
    /// Alias of [`Self::last_write_plate`].
    pub fn last_upload_hosts(&self) -> Vec<Host> {
        self.last_write_plate()
    }

    /// Reads until EOF and uploads all slabs. The data will be erasure coded,
    /// encrypted, and uploaded.
    ///
    /// Pass [Object::default] for new uploads. To resume a previous upload,
    /// pass the object returned from the earlier call. Appending data changes
    /// an object's ID. It must be re-pinned afterward and any references to
    /// the previous ID must be updated.
    ///
    /// # Arguments
    /// * `object` - The object to upload into. Use `Object::default()` for new uploads.
    /// * `r` - The reader to read the data from. It will be read until EOF.
    /// * `options` - The [UploadOptions] to use for the upload.
    ///
    /// # Returns
    /// The object containing the metadata needed to download. The caller must
    /// pin the object to the indexer after uploading.
    pub async fn upload<R: AsyncRead + Unpin + 'static>(
        &self,
        object: Object,
        reader: R,
        options: UploadOptions,
    ) -> Result<Object, UploadError> {
        if !self.hooks.observes_uploads() {
            return self.upload_inner(object, reader, options).await;
        }

        let start = crate::time::Instant::now();
        let attempts = Arc::new(AtomicUsize::new(0));
        let acks = Arc::new(AtomicUsize::new(0));
        let mut options = options;
        {
            let acks = acks.clone();
            let user = options.shard_uploaded.take();
            options.shard_uploaded = Some(Arc::new(move |progress| {
                acks.fetch_add(1, Ordering::Relaxed);
                if let Some(user) = &user {
                    user(progress);
                }
            }));
            let attempts = attempts.clone();
            let user = options.attempt_started.take();
            options.attempt_started = Some(Arc::new(move |attempt| {
                attempts.fetch_add(1, Ordering::Relaxed);
                if let Some(user) = &user {
                    user(attempt);
                }
            }));
        }

        let result = self.upload_inner(object, reader, options).await;
        let elapsed = start.elapsed();
        let attempts = attempts.load(Ordering::Relaxed);
        let acks = acks.load(Ordering::Relaxed);
        match &result {
            Ok(object) => {
                if let Some(hook) = &self.hooks.upload_complete {
                    hooks::fire(
                        "on_upload_complete",
                        hook,
                        UploadCompleteEvent {
                            object_id: object.id(),
                            size: object.size(),
                            slabs: object.slabs().len(),
                            shards_acknowledged: acks,
                            elapsed,
                        },
                    );
                }
            }
            Err(err) => {
                if let Some(hook) = &self.hooks.write_failed {
                    hooks::fire(
                        "on_write_failed",
                        hook,
                        WriteFailedEvent {
                            stage: if attempts > 0 {
                                WriteFailureStage::SentNotRegistered
                            } else {
                                WriteFailureStage::NotSent
                            },
                            error: err.to_string(),
                            object_id: None,
                            write_attempts_started: attempts,
                            shards_acknowledged: acks,
                            slabs_pinned: 0,
                            elapsed,
                        },
                    );
                }
            }
        }
        result
    }

    async fn upload_inner<R: AsyncRead + Unpin + 'static>(
        &self,
        object: Object,
        reader: R,
        options: UploadOptions,
    ) -> Result<Object, UploadError> {
        // Fetch the host directory once for this upload job.
        Self::refresh_hosts(
            &self.app_key,
            &self.api_client,
            &self.hosts,
            &self.last_write_plate,
        )
        .await?;
        upload_object(
            self.hosts.clone(),
            self.app_key.clone(),
            object,
            reader,
            options,
        )
        .await
    }

    /// Uploads the file at `path`. Behaves like [upload](Self::upload)
    /// otherwise.
    ///
    /// # Arguments
    /// * `object` - The object to upload into. Use `Object::default()` for new uploads.
    /// * `path` - The path of the file to upload. It will be read until EOF.
    /// * `options` - The [UploadOptions] to use for the upload.
    ///
    /// # Returns
    /// The object containing the metadata needed to download. The caller must
    /// pin the object to the indexer after uploading.
    #[cfg(feature = "fs")]
    pub async fn upload_path<P: AsRef<Path>>(
        &self,
        object: Object,
        path: P,
        options: UploadOptions,
    ) -> Result<Object, UploadError> {
        let file = tokio::fs::File::open(path).await?;
        self.upload(object, file, options).await
    }

    /// Creates a new packed upload. This allows multiple objects to be packed together
    /// for more efficient uploads. The returned `PackedUpload` can be used to add objects to the upload, and then finalized to get the resulting objects.
    ///
    /// # Arguments
    /// * `options` - The [PackedUploadOptions] to use for the upload.
    ///
    /// # Returns
    /// A [PackedUpload] that can be used to add objects and finalize the upload.
    pub async fn upload_packed(
        &self,
        options: PackedUploadOptions,
    ) -> Result<PackedUpload, UploadError> {
        // Same host-directory fetch as `upload`.
        Self::refresh_hosts(
            &self.app_key,
            &self.api_client,
            &self.hosts,
            &self.last_write_plate,
        )
        .await?;
        PackedUpload::new(self.hosts.clone(), self.app_key.clone(), options)
    }

    /// Returns a [Download] handle that streams the object's data. The handle
    /// implements [tokio::io::AsyncRead] — pipe it into any writer with
    /// [tokio::io::copy] or read chunks directly. In-flight chunk recovery is
    /// cancelled when the handle is dropped.
    ///
    /// The download fetches the object's host map once, up front. That map
    /// response carries a freshness deadline — `Cache-Control: private,
    /// max-age=<seconds>` and `Expires` — and is worth keeping for up to that
    /// long: a read made while the map is fresh finds its hosts topped up for
    /// it, while a read with an older map still works but loses that head
    /// start. The map is not cached by this call; every `download` asks again.
    pub async fn download(
        &self,
        object: &Object,
        options: DownloadOptions,
    ) -> Result<Download, DownloadError> {
        // Fetch this object's host map (`GET /objects/:key/hosts`) into a
        // directory used only by this download. Downloads do not use the
        // upload host list. The map is dropped with the returned `Download`.
        let map_hosts = self
            .api_client
            .object_hosts(&self.app_key.0, &object.id())
            .await
            .map_err(|e| DownloadError::Custom(format!("map fetch: {e:?}")))?;
        let scoped_hosts = self.hosts.scoped(map_hosts);
        let download = Download::new(object, scoped_hosts, self.app_key.clone(), options)?;
        Ok(match &self.hooks.download_complete {
            Some(hook) => download.notify_on_complete(object.id(), hook.clone()),
            None => download,
        })
    }

    /// Retrieves a list of hosts from the indexer matching the provided query
    /// that can be used for uploading and downloading data.
    ///
    /// # Arguments
    /// * `query` - Filtering criteria to select hosts.
    pub async fn hosts(&self, query: HostQuery) -> Result<Vec<Host>, Error> {
        self.api_client
            .hosts(&self.app_key.0, query)
            .await
            .map_err(|e| Error::App(format!("{e:?}")))
    }

    /// Retrieves account information from the indexer.
    pub async fn account(&self) -> Result<Account, Error> {
        self.api_client
            .account(&self.app_key.0)
            .await
            .map_err(|e| Error::App(format!("{e:?}")))
    }

    /// Retrieves an object from the indexer by its key.
    ///
    /// # Arguments
    /// * `key` - The key of the object to retrieve.
    pub async fn object(&self, key: &Hash256) -> Result<Object, Error> {
        let sealed = self
            .api_client
            .object(&self.app_key.0, key)
            .await
            .map_err(|e| Error::App(format!("{e:?}")))?;

        let obj = sealed.open(self.app_key.as_ref())?;
        Ok(obj)
    }

    /// Retrieves a list of object events from the indexer. This
    /// can be used to synchronize local state with the indexer.
    ///
    /// # Arguments
    /// * `cursor` - An optional cursor to continue from a previous call.
    /// * `limit` - An optional limit on the number of events to retrieve.
    pub async fn object_events(
        &self,
        cursor: Option<ObjectsCursor>,
        limit: Option<usize>,
    ) -> Result<Vec<ObjectEvent>, Error> {
        let events = self
            .api_client
            .objects(&self.app_key.0, cursor, limit)
            .await
            .map_err(|e| Error::App(format!("{e:?}")))?;

        let objs = events
            .into_iter()
            .map(|event| {
                let object = match event.object {
                    Some(sealed) => Some(sealed.open(self.app_key.as_ref())?),
                    None => None,
                };
                Ok(ObjectEvent {
                    id: event.id,
                    deleted: event.deleted,
                    updated_at: event.updated_at,
                    object,
                })
            })
            .collect::<Result<_, Error>>()?;

        Ok(objs)
    }

    /// Prunes unused slabs from the indexer. This helps to free up
    /// storage space by removing slabs that are no longer
    /// referenced by objects.
    pub async fn prune_slabs(&self) -> Result<(), Error> {
        self.api_client
            .prune_slabs(&self.app_key.0)
            .await
            .map_err(|e| Error::App(format!("{e:?}")))?;
        Ok(())
    }

    /// Updates the metadata of an object in the indexer. The object
    /// must already be pinned to the indexer.
    ///
    /// # Arguments
    /// * `object` - The object to update.
    pub async fn update_object_metadata(&self, object: &Object) -> Result<(), Error> {
        let sealed = object.seal(self.app_key.as_ref());
        self.api_client
            .pin_object(&self.app_key.0, &sealed)
            .await
            .map_err(|e| Error::App(format!("{e:?}")))?;
        Ok(())
    }

    /// Deletes the object with the given id.
    ///
    /// # Arguments
    /// * `id` - The id of the object to delete.
    pub async fn delete_object(&self, id: &Hash256) -> Result<(), Error> {
        self.api_client
            .delete_object(&self.app_key.0, id)
            .await
            .map_err(|e| Error::App(format!("{e:?}")))
    }

    /// Generates a shared URL for the given object that is valid until the specified time.
    ///
    /// This object should be considered public even if the URL is kept secret,
    /// as anyone with the URL can access the object until the expiration time.
    ///
    /// # Arguments
    /// * `object` - The object to share.
    /// * `valid_until` - The time until which the shared URL is valid.
    pub fn share_object(&self, object: &Object, valid_until: DateTime<Utc>) -> Result<Url, Error> {
        self.api_client
            .shared_object_url(&self.app_key.0, object, valid_until)
            .map_err(|e| Error::App(format!("{e:?}")))
    }

    /// Retrieves a shared object from the given share URL.
    ///
    /// # Arguments
    /// * `share_url` - The URL of the shared object.
    pub async fn shared_object<U: IntoUrl>(&self, share_url: U) -> Result<Object, Error> {
        let share_url = share_url
            .into_url()
            .map_err(|e| Error::App(format!("{e:?}")))?;
        self.api_client
            .shared_object(share_url)
            .await
            .map_err(|e| Error::App(format!("{e:?}")))
    }

    /// Pins an object to the indexer
    pub async fn pin_object(&self, object: &Object) -> Result<(), Error> {
        let Some(hook) = &self.hooks.write_failed else {
            return self.pin_object_inner(object).await.map_err(|(_, e)| e);
        };

        let start = crate::time::Instant::now();
        self.pin_object_inner(object)
            .await
            .map_err(|(slabs_pinned, err)| {
                hooks::fire(
                    "on_write_failed",
                    hook,
                    WriteFailedEvent {
                        stage: WriteFailureStage::PinFailed,
                        error: err.to_string(),
                        object_id: Some(object.id()),
                        write_attempts_started: 0,
                        shards_acknowledged: 0,
                        slabs_pinned,
                        elapsed: start.elapsed(),
                    },
                );
                err
            })
    }

    /// Pins the object. On error, also returns how many slabs the indexer
    /// had confirmed as pinned.
    async fn pin_object_inner(&self, object: &Object) -> Result<(), (usize, Error)> {
        let slabs: Vec<SlabPinParams> = object
            .slabs()
            .iter()
            .map(|s| SlabPinParams {
                version: s.version,
                encryption_key: s.encryption_key.clone(),
                min_shards: s.min_shards,
                sectors: s.sectors.clone(),
            })
            .collect();

        const BATCH_SIZE: usize = 50;
        let mut pinned = 0;
        for batch in slabs.chunks(BATCH_SIZE) {
            self.api_client
                .pin_slabs(&self.app_key.0, batch)
                .await
                .map_err(|e| (pinned, Error::App(format!("{e:?}"))))?;
            pinned += batch.len();
        }

        self.api_client
            .pin_object(&self.app_key.0, &object.seal(self.app_key.as_ref()))
            .await
            .map_err(|e| (pinned, Error::App(format!("{e:?}"))))?;
        Ok(())
    }

    /// Retrieves a pinned slab from the indexer by its id.
    pub async fn slab(&self, id: &Hash256) -> Result<PinnedSlab, Error> {
        self.api_client
            .slab(&self.app_key.0, id)
            .await
            .map_err(|e| Error::App(format!("{e:?}")))
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(test)]
mod test {
    use super::*;

    fn random_seed() -> [u8; 32] {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        seed
    }

    #[tokio::test]
    async fn test_mock_network_object_roundtrip() {
        use std::io::Cursor;
        use tokio::io::AsyncReadExt;

        use crate::mock::MockNetwork;

        let network = MockNetwork::new();
        network.add_hosts(40);

        let sdk = network
            .sdk(AppKey::import(random_seed()))
            .await
            .expect("sdk creation failed");

        let data: Vec<u8> = (0..(1 << 20)).map(|i| i as u8).collect();
        let object = sdk
            .upload(
                Object::new(Some(b"metadata".to_vec())),
                Cursor::new(data.clone()),
                UploadOptions::default(),
            )
            .await
            .expect("upload failed");
        assert!(!object.slabs().is_empty());

        sdk.pin_object(&object).await.expect("pin failed");
        assert_eq!(network.pinned_slabs(), object.slabs().len());

        // the indexer stores the sealed object, so this round-trips through
        // seal/open rather than handing back what was pinned
        let fetched = sdk.object(&object.id()).await.expect("object fetch failed");
        assert_eq!(fetched.slabs(), object.slabs());
        assert_eq!(fetched.metadata, b"metadata".to_vec());

        let mut reader = sdk
            .download(&fetched, DownloadOptions::default())
            .await
            .expect("download failed");
        let mut downloaded = Vec::new();
        reader
            .read_to_end(&mut downloaded)
            .await
            .expect("read failed");
        assert_eq!(downloaded, data);

        sdk.delete_object(&object.id())
            .await
            .expect("delete failed");
        assert!(sdk.object(&object.id()).await.is_err());

        sdk.prune_slabs().await.expect("prune failed");
        assert_eq!(network.pinned_slabs(), 0);
    }

    #[tokio::test]
    async fn test_no_periodic_host_refresh() {
        // Connect must not call `GET /hosts`, and nothing refreshes the
        // directory in the background. Uploads fetch it themselves.
        use std::sync::atomic::{AtomicUsize, Ordering};

        use httptest::http::{Response, StatusCode};
        use httptest::matchers::*;
        use httptest::{Expectation, Server};

        use crate::{AppKey, Host};

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = hits.clone();
        let server = Server::run();
        server.expect(
            Expectation::matching(request::method_path("GET", "/hosts"))
                .times(..)
                .respond_with(move || {
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(serde_json::to_string(&Vec::<Host>::new()).unwrap())
                        .unwrap()
                }),
        );

        let app_key = Arc::new(AppKey::import(random_seed()));
        let client = crate::app_client::Client::new(server.url("/").to_string()).unwrap();

        let sdk = Sdk::with_backends(client, crate::rhp4::Client::mock(), app_key)
            .await
            .expect("sdk creation failed");

        // `connected()`/`with_backends` must not have touched /hosts.
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "connect must not GET /hosts"
        );

        // No background task exists to fire later, either.
        tokio::time::sleep(crate::time::Duration::from_millis(300)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "no periodic refresh must fire"
        );

        // sanity: the Sdk still exists and its (empty) host list reflects
        // that nothing was ever populated outside of an explicit job.
        drop(sdk);
    }
}
