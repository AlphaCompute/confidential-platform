use std::path::{Path, PathBuf};

type Source = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An input, a document or a key file that fails a check; the text names the check.
    #[error("{0}")]
    Invalid(String),
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{what}: {source}")]
    Json {
        what: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("{what}: {source}; fix the YAML")]
    Yaml {
        what: String,
        #[source]
        source: serde_yaml_ng::Error,
    },
    #[error(transparent)]
    Client(#[from] alpha_client::Error),
    #[error(transparent)]
    Channel(#[from] alpha_channel::Error),
    /// A failure inside a shared crate's parser, verifier or signer.
    #[error("{what}: {source}")]
    Context {
        what: String,
        #[source]
        source: Source,
    },
    #[error("genpolicy: {0}; it runs on Linux x86_64 only")]
    Genpolicy(#[source] std::io::Error),
    #[error(transparent)]
    Other(Source),
}

impl Error {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }

    pub(crate) fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Self {
        let path = path.to_path_buf();
        move |source| Self::Io { path, source }
    }

    pub(crate) fn json(what: impl Into<String>) -> impl FnOnce(serde_json::Error) -> Self {
        let what = what.into();
        move |source| Self::Json { what, source }
    }

    pub(crate) fn yaml(what: impl Into<String>) -> impl FnOnce(serde_yaml_ng::Error) -> Self {
        let what = what.into();
        move |source| Self::Yaml { what, source }
    }

    pub(crate) fn context<E>(what: impl Into<String>) -> impl FnOnce(E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        let what = what.into();
        move |source| Self::Context {
            what,
            source: Box::new(source),
        }
    }

    pub(crate) fn other<E>(source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::Other(Box::new(source))
    }
}
