Rails.application.routes.draw do
  # skip: :all -- the MAPPING without any routes.
  #
  # Devise needs a mapping to exist (Devise::Mapping.find_scope! raises without
  # one, including from its mailers), but this app deliberately has no Devise
  # controllers: credential endpoints are its own API, because consuming apps
  # build their own forms and post to them.
  devise_for :identities, skip: :all

  # Discovery. Unauthenticated by design -- these documents exist so a verifier
  # can find the public keys without credentials.
  get "/.well-known/jwks.json", to: "well_known#jwks", format: false
  get "/.well-known/openid-configuration", to: "well_known#openid_configuration", format: false

  # Single sign-on. The ONE surface that sees a cookie, which is why it has its
  # own path prefix: the cookie is scoped to /sso, so the browser never attaches
  # it to anything under /api.
  #
  # client_id is a QUERY parameter here, unlike the credential endpoints below.
  # The reason those need it in the path is CORS -- a preflight can see only the
  # URL -- and there is no preflight on a top-level navigation, which is the
  # only way this endpoint is ever reached. The property that matters is
  # untouched: the realm still comes from a Client record looked up by this
  # id, never from a request parameter. Discovery also has to publish ONE
  # authorization_endpoint, which a per-client path could not be.
  scope "sso", module: :sso do
    get "authorize", to: "authorizations#show"

    # The hosted login page: the only HTML this server serves outside mailers.
    #
    # It exists because every alternative leaves the password in an
    # application's own origin, where that application's XSS steals the
    # credential rather than a session -- and because only a top-level page on
    # this origin gives somebody an address bar to check who is asking. See
    # Sso::LoginsController.
    get "login", to: "logins#new", as: :sso_login_form
    post "login", to: "logins#create", as: :sso_login
    post "login/mfa", to: "logins#mfa", as: :sso_login_mfa

    # Forgot and reset password, hosted here for the same reason as the login
    # page: the reset form takes a new password. See Sso::PasswordsController.
    get "password/forgot", to: "passwords#new", as: :sso_password_forgot
    post "password/forgot", to: "passwords#create"
    get "password/reset", to: "passwords#edit", as: :sso_password_reset
    # The emailed link carries the token in the path, so its only query
    # parameter is client_id: no ampersand for a click-tracking redirect to
    # mangle. The query form above stays for links already sent.
    get "password/reset/:token", to: "passwords#edit", as: :sso_password_reset_link, constraints: { token: %r{[^/]+} }
    post "password/reset", to: "passwords#update"

    # The logo, from bytes held here, so img-src 'self' holds on a page that
    # takes a password.
    get "logo", to: "theme_logos#show", as: :sso_theme_logo
  end

  # Credential endpoints, scoped by client_id in the PATH.
  #
  # In the path because a CORS preflight can see nothing else: it carries the
  # Origin, the method and the names of requested headers, but no body and no
  # header values. Per-client origin checking therefore has to read the client
  # from the URL.
  # "apps" rather than "clients", and a readable client_id rather than a random
  # one -- the identifier is public either way, so legibility is free. The
  # segment is kept so a client_id can never collide with a top-level API path.
  scope "api/apps/:client_id", module: :api do
    match "*any", to: "preflight#handle", via: :options

    post "auth/sign_in", to: "sessions#create"
    post "auth/sign_up", to: "registrations#create"
    post "auth/confirm_email", to: "confirmations#create"
    post "auth/resend_confirmation", to: "confirmations#resend"
    post "auth/verify_mfa", to: "mfa#verify"
    post "auth/forgot_password", to: "passwords#create"
    post "auth/reset_password", to: "passwords#update"
    # Session management. sign_out moved off SessionsController (which handles
    # sign-IN and is unauthenticated) onto the authenticated controller, because
    # revoking the right session requires knowing which token asked.
    delete "auth/sign_out", to: "user_sessions#sign_out"
    post "auth/refresh", to: "refreshes#create"

    # Redeems an authorization code from /sso/authorize. In the path-scoped
    # block, not under /sso, because this one IS preflighted -- see
    # Api::TokensController.
    post "auth/token", to: "tokens#create"
    get "auth/sessions", to: "user_sessions#index"
    delete "auth/sessions", to: "user_sessions#destroy_all"
    delete "auth/sessions/:id", to: "user_sessions#destroy"

    # Revoking a whole device, which neither of the two above could express: one
    # ends a single application on a device, the other ends everything
    # everywhere. The id is a device_id as the sessions list reports it.
    delete "auth/devices/:id", to: "user_sessions#destroy_device"

    get "auth/mfa", to: "mfa_enrollment#show"
    post "auth/mfa/setup", to: "mfa_enrollment#setup"
    post "auth/mfa/enable", to: "mfa_enrollment#enable"
    post "auth/mfa/disable", to: "mfa_enrollment#disable"
    post "auth/mfa/regenerate_backup_codes", to: "mfa_enrollment#regenerate_backup_codes"
    get "auth/mfa/backup_codes", to: "mfa_enrollment#backup_codes"
    put "auth/change_password", to: "password_changes#update"
    put "auth/profile", to: "profiles#update"

    # The realm's password requirements. The unauthenticated read feeds the
    # checklist on sign-up and reset forms; the authenticated pair says who may
    # change them and is the only way to (realm owners only).
    get "password_policy", to: "password_policies#show"
    get "auth/password_policy", to: "realm_password_policies#show"
    put "auth/password_policy", to: "realm_password_policies#update"

    # Exchange this application's token for one usable at another application
    # in the same realm, for the same identity. Gated on that identity holding
    # a grant for the target.
    post "auth/exchange", to: "exchanges#create"
  end

  # Define your application routes per the DSL in https://guides.rubyonrails.org/routing.html

  # Reveal health status on /up that returns 200 if the app boots with no exceptions, otherwise 500.
  # Can be used by load balancers and uptime monitors to verify that the app is live.
  #
  # Kamal's container healthcheck uses this one. It answers HTML, so it cannot
  # carry a deployed commit -- see /api/health below, which exists for that.
  get "up" => "rails/health#show", as: :rails_health_check

  # Liveness as JSON, plus the deployed commit to an authorized caller. Outside
  # the api/apps/:client_id scope on purpose: no client, no origin allowlist.
  get "api/health", to: "api/health#show"

  # Defines the root path route ("/")
  # root "posts#index"
end
