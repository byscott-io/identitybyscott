# frozen_string_literal: true

require "rails_helper"

# The hosted pages in the visitor's language (#872): the application's
# ui_locales, carried signed through the login redirect, then the browser's
# Accept-Language, then US English. No session, cookie or script involved.
RSpec.describe "the hosted pages' language" do
  let(:signing_key) { OpenSSL::PKey::RSA.generate(2048) }
  let(:realm) { create(:realm, require_email_confirmation: false, sso_enabled: true) }
  let(:callback) { "https://app.example.com/auth/callback" }
  let(:client) { create(:client, realm: realm, redirect_uris: callback, allowed_origins: "https://app.example.com") }
  let(:challenge) { Base64.urlsafe_encode64(OpenSSL::Digest::SHA256.digest("v" * 64), padding: false) }

  around do |example|
    ENV["IDENTITY_SIGNING_KEY"] = signing_key.to_pem
    ENV["IDENTITY_ISSUER"] = "https://identity.test"
    SigningKeys.reset!
    example.run
  ensure
    ENV.delete("IDENTITY_SIGNING_KEY")
    ENV.delete("IDENTITY_ISSUER")
    SigningKeys.reset!
  end

  def pending_token(**extra)
    PendingAuthorization.encode(client_id: client.client_id, redirect_uri: callback,
                                state: "s", code_challenge: challenge, **extra)
  end

  def visit_login(headers: {}, **extra)
    get "/sso/login", params: { authorization: pending_token(**extra) }, headers: headers
  end

  it "is US English with nothing to go on" do
    visit_login
    expect(response.body).to include('<html lang="en">', "Forgot password?")
    expect(response.headers["Content-Language"]).to eq("en")
  end

  it "follows the browser's Accept-Language, narrowed to a language it has" do
    visit_login(headers: { "Accept-Language" => "de, es-MX;q=0.9, fr;q=0.8" })
    expect(response.body).to include('<html lang="es">', "¿Olvidaste tu contraseña?", "Iniciando sesión en")
    expect(response.headers["Content-Language"]).to eq("es")
    expect(response.headers["Vary"]).to include("Accept-Language")
  end

  it "prefers the application's ui_locales to the browser" do
    visit_login(ui_locales: "fr-CA", headers: { "Accept-Language" => "es" })
    expect(response.body).to include('<html lang="fr">', "Mot de passe oublié ?")
  end

  it "carries ui_locales from /sso/authorize, cleaned, inside the signed redirect" do
    get "/sso/authorize", params: {
      client_id: client.client_id, redirect_uri: callback, response_type: "code",
      state: "s", code_challenge: challenge, code_challenge_method: "S256",
      ui_locales: "<b> fr-ca es"
    }
    token = URI.decode_www_form(URI.parse(response.headers["Location"]).query).to_h["authorization"]
    expect(PendingAuthorization.decode(token)[:ui_locales]).to eq("fr-CA es")
  end

  it "shows a rejected password in the chosen language" do
    visit_login(headers: { "Accept-Language" => "fr" })
    csrf = response.body[/name="authenticity_token" value="([^"]+)"/, 1]
    post "/sso/login", params: { authenticity_token: csrf, authorization: pending_token,
                                 email: "nobody@example.com", password: "wrong" },
                       headers: { "Accept-Language" => "fr" }
    expect(response.body).to include("Adresse e-mail ou mot de passe incorrect.")
  end

  # rescue_from renders outside the action's callbacks, where the chosen
  # language would otherwise be lost.
  it "shows the stale-form page in the chosen language" do
    post "/sso/login", params: { authenticity_token: "forged", authorization: pending_token },
                       headers: { "Accept-Language" => "es" }
    expect(response.body).to include('<html lang="es">', "Este formulario ya no es válido.")
  end

  it "shows the password pages and the realm's rules in the chosen language" do
    get "/sso/password/forgot", params: { client_id: client.client_id }, headers: { "Accept-Language" => "es" }
    expect(response.body).to include("Restablece tu contraseña", "Restableciendo tu contraseña en")
  end

  it "advertises its languages in discovery" do
    get "/.well-known/openid-configuration"
    expect(response.parsed_body["ui_locales_supported"]).to eq(%w[en es fr])
  end
end
