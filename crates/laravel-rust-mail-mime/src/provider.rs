//! Laravel for Rust service provider registering [`MailMimeConfig`] and [`MailMimeService`].

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::adapter::MailMimeService;
use crate::config::MailMimeConfig;

/// Registers the `mail_mime` configuration section and [`MailMimeService`] singleton.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_mail_mime::MailMimeServiceProvider;
///
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(MailMimeServiceProvider::new());
/// });
/// ```
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct MailMimeServiceProvider;

impl MailMimeServiceProvider {
    /// Creates the service provider.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl ServiceProvider for MailMimeServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|app: Container| async move {
            let config = app.config().section::<MailMimeConfig>().clone();
            MailMimeService::new(config).map_err(|error| laravel::abort_with(500, error.to_string()))
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<MailMimeConfig>();
        config
            .validate()
            .map_err(|error| laravel::abort_with(500, error.to_string()))?;
        app.resolve::<MailMimeService>().await?;
        Ok(())
    }
}
