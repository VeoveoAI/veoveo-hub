//! Unmodified native v1 protocol. No namespace, proxy, or replacement auth path.
use anyhow::{Context, Result};
use lore_proto::lore::{
    model::v1::Repository,
    repository::v1::{
        RepositoryCreateRequest, RepositoryListRequest, RepositoryMetadataGetRequest,
        repository_service_client::RepositoryServiceClient,
    },
};
use tonic::{
    Request,
    transport::{Channel, ClientTlsConfig},
};

use super::{BranchId, Deployment, RepositoryId};

#[derive(Debug, thiserror::Error)]
#[error("native repository request refused: {0}")]
pub(crate) struct NativeRefusal(pub tonic::Code);

#[derive(Clone)]
pub(crate) struct Client(RepositoryServiceClient<Channel>);
impl Client {
    pub async fn connect(deployment: &Deployment) -> Result<Self> {
        let channel = deployment
            .tls_endpoint()?
            .connect_timeout(std::time::Duration::from_secs(30))
            .timeout(std::time::Duration::from_secs(30))
            .tls_config(ClientTlsConfig::new().with_native_roots())?
            .connect()
            .await
            .context("connect native repository service")?;
        Ok(Self(RepositoryServiceClient::new(channel)))
    }
    /// Stock native listing; no experimental fields or response headers.
    pub async fn list(&mut self, token: &str) -> Result<Vec<Repository>> {
        use prost::Message;
        let mut stream = self
            .0
            .repository_list(authorized(RepositoryListRequest { creator: None }, token)?)
            .await
            .map_err(|status| NativeRefusal(status.code()))?
            .into_inner();
        let mut repositories = Vec::new();
        let mut bytes = 0usize;
        let mut ids = std::collections::HashSet::new();
        while let Some(record) = stream
            .message()
            .await
            .map_err(|status| NativeRefusal(status.code()))?
        {
            bytes += record.encoded_len();
            anyhow::ensure!(
                repositories.len() < 4096 && bytes <= 16 * 1024 * 1024,
                "native repository listing exceeds bound"
            );
            let repository = record
                .repository
                .context("native listing returned no repository")?;
            validate_repository(&repository)?;
            anyhow::ensure!(
                ids.insert(repository.id.clone()),
                "native listing repeats a repository"
            );
            repositories.push(repository);
        }
        Ok(repositories)
    }

    /// Stock list skips unreadable entries. An omitted held grant is harmless only
    /// when the native pointer lookup confirms absence, not when its blob is broken.
    pub async fn omitted_is_absent(&mut self, id: &RepositoryId, token: &str) -> Result<()> {
        let answer = self
            .0
            .repository_metadata_get(authorized(
                RepositoryMetadataGetRequest {
                    id: hex::decode(id.as_str())?.into(),
                },
                token,
            )?)
            .await;
        match answer {
            Err(status) if status.code() == tonic::Code::NotFound => Ok(()),
            Err(status) => Err(NativeRefusal(status.code()).into()),
            Ok(answer) => {
                anyhow::ensure!(
                    super::repository_metadata::absent_pointer(&answer.into_inner().metadata)?,
                    "native list omitted an existing repository metadata pointer"
                );
                Ok(())
            }
        }
    }

    /// Create the repository `id` with its default branch `main` as the token's person,
    /// whom Lore records as its creator. Lore answers a repository of that ID and name
    /// that exists already, whoever created it, with its record unchanged.
    pub async fn create_repository(
        &mut self,
        id: &RepositoryId,
        branch: &BranchId,
        name: &str,
        description: &str,
        token: &str,
    ) -> Result<Repository> {
        let request = RepositoryCreateRequest {
            id: hex::decode(id.as_str())?.into(),
            default_branch_id: hex::decode(branch.as_str())?.into(),
            name: name.into(),
            description: description.into(),
            default_branch_name: "main".into(),
            creator: None,
        };
        self.0
            .repository_create(authorized(request, token)?)
            .await
            .map_err(|status| NativeRefusal(status.code()))?
            .into_inner()
            .repository
            .context("native repository Create returned no repository")
    }
}
fn authorized<T>(message: T, token: &str) -> Result<Request<T>> {
    let mut request = Request::new(message);
    request
        .metadata_mut()
        .insert("authorization", format!("Bearer {token}").parse()?);
    Ok(request)
}

fn validate_repository(repository: &Repository) -> Result<()> {
    anyhow::ensure!(
        repository.id.len() == 16
            && !repository.name.is_empty()
            && repository.name.len() <= 256
            && !repository.default_branch_name.is_empty()
            && repository.default_branch_name.len() <= 256,
        "native listing returned invalid repository fields"
    );
    super::repository_metadata::absent_pointer(&repository.metadata)?;
    Ok(())
}

#[cfg(test)]
mod stock_listing_tests {
    use super::*;
    use lore_proto::lore::repository::v1::{
        RepositoryCreateResponse, RepositoryDeleteRequest, RepositoryDeleteResponse,
        RepositoryGetRequest, RepositoryGetResponse, RepositoryListResponse,
        RepositoryMetadataGetResponse, RepositoryMetadataSetRequest, RepositoryMetadataSetResponse,
        repository_service_server::{RepositoryService, RepositoryServiceServer},
    };
    use tonic::{Response, Status};

    // Synthetic stock-v1 protocol fixture: no filter extensions or headers exist.
    #[derive(Clone)]
    struct Stock;
    fn record() -> Repository {
        Repository {
            id: vec![1; 16].into(),
            name: "source-project".into(),
            default_branch_name: "workspace".into(),
            metadata: vec![9; 32].into(),
            ..Default::default()
        }
    }
    #[tonic::async_trait]
    impl RepositoryService for Stock {
        type RepositoryListStream =
            futures::stream::Iter<std::vec::IntoIter<Result<RepositoryListResponse, Status>>>;
        async fn repository_list(
            &self,
            request: Request<RepositoryListRequest>,
        ) -> Result<Response<Self::RepositoryListStream>, Status> {
            assert_eq!(
                request.metadata().get("authorization").unwrap(),
                "Bearer fixture-login-token"
            );
            assert!(request.into_inner().creator.is_none());
            Ok(Response::new(futures::stream::iter(vec![Ok(
                RepositoryListResponse {
                    repository: Some(record()),
                },
            )])))
        }
        async fn repository_metadata_get(
            &self,
            request: Request<RepositoryMetadataGetRequest>,
        ) -> Result<Response<RepositoryMetadataGetResponse>, Status> {
            assert_eq!(
                request.metadata().get("authorization").unwrap(),
                "Bearer fixture-repository-token"
            );
            match request.into_inner().id[0] {
                2 => Err(Status::not_found("synthetic absent pointer")),
                3 => Ok(Response::new(RepositoryMetadataGetResponse {
                    metadata: vec![0; 32].into(),
                })),
                4 => Ok(Response::new(RepositoryMetadataGetResponse {
                    metadata: vec![9; 32].into(),
                })),
                5 => Err(Status::unavailable("synthetic I/O failure")),
                6 => Err(Status::permission_denied("synthetic denied repository")),
                _ => Ok(Response::new(RepositoryMetadataGetResponse {
                    metadata: Vec::new().into(),
                })),
            }
        }
        async fn repository_create(
            &self,
            _: Request<RepositoryCreateRequest>,
        ) -> Result<Response<RepositoryCreateResponse>, Status> {
            Err(Status::unimplemented("fixture"))
        }
        async fn repository_delete(
            &self,
            _: Request<RepositoryDeleteRequest>,
        ) -> Result<Response<RepositoryDeleteResponse>, Status> {
            Err(Status::unimplemented("fixture"))
        }
        async fn repository_get(
            &self,
            _: Request<RepositoryGetRequest>,
        ) -> Result<Response<RepositoryGetResponse>, Status> {
            Err(Status::unimplemented("fixture"))
        }
        async fn repository_rename(
            &self,
            _: Request<lore_proto::lore::repository::v1::RepositoryRenameRequest>,
        ) -> Result<Response<lore_proto::lore::repository::v1::RepositoryRenameResponse>, Status>
        {
            Err(Status::unimplemented(
                "synthetic fixture does not implement this native operation",
            ))
        }
        async fn scope_create(
            &self,
            _: Request<lore_proto::lore::repository::v1::ScopeCreateRequest>,
        ) -> Result<Response<lore_proto::lore::repository::v1::ScopeCreateResponse>, Status>
        {
            Err(Status::unimplemented(
                "synthetic fixture does not implement this native operation",
            ))
        }
        async fn scope_get(
            &self,
            _: Request<lore_proto::lore::repository::v1::ScopeGetRequest>,
        ) -> Result<Response<lore_proto::lore::repository::v1::ScopeGetResponse>, Status> {
            Err(Status::unimplemented(
                "synthetic fixture does not implement this native operation",
            ))
        }
        async fn scope_rename(
            &self,
            _: Request<lore_proto::lore::repository::v1::ScopeRenameRequest>,
        ) -> Result<Response<lore_proto::lore::repository::v1::ScopeRenameResponse>, Status>
        {
            Err(Status::unimplemented(
                "synthetic fixture does not implement this native operation",
            ))
        }
        async fn scope_archive(
            &self,
            _: Request<lore_proto::lore::repository::v1::ScopeArchiveRequest>,
        ) -> Result<Response<lore_proto::lore::repository::v1::ScopeArchiveResponse>, Status>
        {
            Err(Status::unimplemented(
                "synthetic fixture does not implement this native operation",
            ))
        }
        async fn repository_metadata_set(
            &self,
            _: Request<RepositoryMetadataSetRequest>,
        ) -> Result<Response<RepositoryMetadataSetResponse>, Status> {
            Err(Status::unimplemented("fixture"))
        }
    }

    #[tokio::test]
    async fn stock_list_and_omitted_grant_checks_keep_absence_distinct_from_unreadable() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(RepositoryServiceServer::new(Stock))
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await
                .unwrap();
        });
        let channel = Channel::from_shared(format!("http://{address}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = Client(RepositoryServiceClient::new(channel));
        let rows = client.list("fixture-login-token").await.unwrap();
        assert_eq!(rows, vec![record()]);
        for byte in [2, 3] {
            let id = RepositoryId::parse(hex::encode([byte; 16])).unwrap();
            client
                .omitted_is_absent(&id, "fixture-repository-token")
                .await
                .unwrap();
        }
        for byte in [4, 5, 6, 7] {
            let id = RepositoryId::parse(hex::encode([byte; 16])).unwrap();
            assert!(
                client
                    .omitted_is_absent(&id, "fixture-repository-token")
                    .await
                    .is_err()
            );
        }
        server.abort();
    }

    #[test]
    fn native_record_identity_default_and_metadata_pointer_are_required() {
        assert!(validate_repository(&record()).is_ok());
        for invalid in [
            Repository {
                id: vec![1; 15].into(),
                ..record()
            },
            Repository {
                name: String::new(),
                ..record()
            },
            Repository {
                default_branch_name: String::new(),
                ..record()
            },
            Repository {
                metadata: Vec::new().into(),
                ..record()
            },
        ] {
            assert!(validate_repository(&invalid).is_err());
        }
    }
}
