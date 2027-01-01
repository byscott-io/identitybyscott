require_relative "boot"

require "rails"
# Pick the frameworks you want:
require "active_model/railtie"
require "active_job/railtie"
require "active_record/railtie"
# require "active_storage/engine"
require "action_controller/railtie"
require "action_mailer/railtie"
# require "action_mailbox/engine"
# require "action_text/engine"
require "action_view/railtie"
require "action_cable/engine"
# require "rails/test_unit/railtie"

# Require the gems listed in Gemfile, including any gems
# you've limited to :test, :development, or :production.
Bundler.require(*Rails.groups)

module Identitybyscott
  class Application < Rails::Application
    # Initialize configuration defaults for originally generated Rails version.
    config.load_defaults 8.1

    # Please, add to the `ignore` list any other `lib` subdirectories that do
    # not contain `.rb` files, or that should not be reloaded or eager loaded.
    # Common ones are `templates`, `generators`, or `middleware`, for example.
    config.autoload_lib(ignore: %w[assets tasks])

    # Configuration for the application, engines, and railties goes here.
    #
    # These settings can be overridden in specific environments using the files
    # in config/environments, which are processed later.
    #
    # config.time_zone = "Central Time (US & Canada)"
    # config.eager_load_paths << Rails.root.join("extras")

    # Only loads a smaller set of middleware suitable for API only apps.
    # Middleware like session, flash, cookies can be added back manually.
    # Skip views, helpers and assets when generating a new resource.
    config.api_only = true

    # The hosted pages and mail in these languages (#872); PageLanguage picks
    # one per request. A key missing from a translation falls back to English,
    # which spec/i18n/locale_parity_spec.rb stops from happening unnoticed.
    config.i18n.available_locales = %i[en es fr]
    config.i18n.default_locale = :en
    config.i18n.fallbacks = [ :en ]

    # api_only omits the cookie middleware. It is added back for ONE cookie --
    # the single sign-on session, see SsoCookie -- and the middleware is the
    # whole of what comes back: no session store, no flash, no CSRF token.
    #
    # So there is still no ambient credential for the API. The cookie is path
    # scoped to /sso, which means the browser never attaches it to a credential
    # endpoint, and nothing in app/controllers/api reads it.
    config.middleware.use ActionDispatch::Cookies
  end
end
