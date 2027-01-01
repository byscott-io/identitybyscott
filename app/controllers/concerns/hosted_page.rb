# frozen_string_literal: true

# What every page this server renders shares: the sign-in page and the
# password pages. Stated once, so a page added later cannot come out with a
# weaker policy than the one that takes a password.
#
# The pages carry NO JavaScript, so they ship `script-src 'none'`. That is what
# makes HTML acceptable in the process holding the signing key and every
# password hash: there is no script to hijack, so views create no XSS surface.
module HostedPage
  extend ActiveSupport::Concern

  included do
    # Rails' forgery protection is ON. DoubleSubmitCsrf keeps it on and replaces
    # only the session-dependent half -- see verified_request? there -- so every
    # action is covered by Rails' own before_action rather than by each one
    # remembering to check. A refused token raises InvalidAuthenticityToken.
    include DoubleSubmitCsrf
    include ChoosesLanguage

    layout "sso"

    rescue_from ActionController::InvalidAuthenticityToken, with: :render_stale_form
    before_action :apply_security_headers
    helper_method :style_nonce
  end

  private

  # Every one of these matters on a page that takes a password.
  def apply_security_headers
    response.set_header("Content-Security-Policy", content_security_policy)
    response.set_header("X-Content-Type-Options", "nosniff")
    # So the URL -- which can carry state, a PKCE challenge or a reset token --
    # is not handed to anybody in a Referer.
    response.set_header("Referrer-Policy", "no-referrer")
    response.set_header("Cache-Control", "no-store")
  end

  def content_security_policy
    [
      # Nothing loads by default, and script loads at all.
      "default-src 'none'",
      "script-src 'none'",
      # The one inline <style> block, by nonce rather than 'unsafe-inline', so
      # a hypothetical injection could not add a second one.
      "style-src 'nonce-#{style_nonce}'",
      # data: for an inline logo; 'self' for one served from here.
      "img-src 'self' data:",
      form_action,
      # Never embedded -- an embedded page cannot show whose it is.
      "frame-ancestors 'none'",
      "base-uri 'none'"
    ].join("; ")
  end

  # The forms post here. A page whose POST answers with a cross-origin redirect
  # widens this; see Sso::LoginsController#form_action.
  def form_action
    "form-action 'self'"
  end

  # A form this browser was not given -- a cross-site submission, or a tab left
  # open long enough for the cookie to go. Said the same way either way, and
  # without naming CSRF to whoever sent it.
  def render_stale_form
    @theme = Theme::DEFAULTS
    # rescue_from renders outside the action's callbacks, so outside
    # ChoosesLanguage's around_action: choose again here.
    I18n.with_locale(chosen_language) do
      render "sso/logins/stale", status: :unprocessable_content
    end
  end

  def too_many_requests
    @theme = Theme::DEFAULTS
    render "sso/logins/throttled", status: :too_many_requests
  end

  def style_nonce
    @style_nonce ||= SecureRandom.base64(16)
  end
end
