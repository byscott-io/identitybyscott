# frozen_string_literal: true

require "rails_helper"

# A login host per realm.
#
# Password managers save a login by web address, so realms that share this
# server's one address look like one site with several passwords for the same
# email. A realm may therefore have a hostname of its own for the hosted pages.
#
# The properties that matter, in the order a request meets them:
#
#   * a realm with NO login host is untouched -- served on the default address,
#     exactly as before, so nothing changes until a realm is switched on
#   * on the default address, a switched-on realm is redirected to its host
#     with the request intact, and never rendered there -- no fallback
#   * a login host serves its own realm and nothing else; another realm's
#     client is answered the way an unknown client is
#   * credentials are only ever accepted on the realm's own host
RSpec.describe "a realm's login host" do
  let(:signing_key) { OpenSSL::PKey::RSA.generate(2048) }

  let(:default_host) { "www.example.com" }
  let(:login_host) { "suite-a.login.test" }

  let(:hosted) do
    create(:realm, key: "suite-a", require_email_confirmation: false, sso_enabled: true,
                   login_host: login_host)
  end
  let(:plain) { create(:realm, key: "suite-b", require_email_confirmation: false, sso_enabled: true) }

  let(:callback) { "https://a.example.com/auth/callback" }
  let(:second_callback) { "https://a2.example.com/auth/callback" }
  let(:plain_callback) { "https://b.example.com/auth/callback" }

  let(:client) do
    create(:client, realm: hosted, redirect_uris: callback, allowed_origins: "https://a.example.com",
                    app_base_url: "https://a.example.com")
  end
  let(:second_client) do
    create(:client, realm: hosted, redirect_uris: second_callback, allowed_origins: "https://a2.example.com",
                    app_base_url: "https://a2.example.com")
  end
  let(:plain_client) do
    create(:client, realm: plain, redirect_uris: plain_callback, allowed_origins: "https://b.example.com",
                    app_base_url: "https://b.example.com")
  end

  let(:password) { "Correct horse battery staple 1" }
  let!(:identity) do
    create(:identity, realm: hosted, signup_client: client, email: "ada@example.com",
                      password: password, confirmed_at: Time.current)
  end
  let!(:plain_identity) do
    create(:identity, realm: plain, signup_client: plain_client, email: "ada@example.com",
                      password: password, confirmed_at: Time.current)
  end

  before { identity.grants.create!(client: second_client) }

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

  def verifier = @verifier ||= SecureRandom.urlsafe_base64(64)
  def challenge = Base64.urlsafe_encode64(OpenSSL::Digest::SHA256.digest(verifier), padding: false)

  def authorize_params(app, redirect_uri, **extra)
    { client_id: app.client_id, redirect_uri: redirect_uri, response_type: "code",
      state: "opaque-state", code_challenge: challenge, code_challenge_method: "S256" }.merge(extra)
  end

  def authorize(app, redirect_uri, **extra)
    get "/sso/authorize", params: authorize_params(app, redirect_uri, **extra)
  end

  def location = URI.parse(response.headers["Location"].to_s)
  def query = URI.decode_www_form(location.query.to_s).to_h

  def pending_token(app = client, redirect_uri = callback)
    PendingAuthorization.encode(client_id: app.client_id, redirect_uri: redirect_uri,
                                state: "opaque-state", code_challenge: challenge)
  end

  def form_value(name) = response.body[/name="#{name}" value="([^"]+)"/, 1]

  # The real two-step on whatever host is current: GET the page for its CSRF
  # cookie and token, then POST the credentials.
  def sign_in_on_page(app = client, redirect_uri = callback)
    get "/sso/login", params: { authorization: pending_token(app, redirect_uri) }
    expect(response).to have_http_status(:ok)
    post "/sso/login", params: {
      authenticity_token: form_value("authenticity_token"), authorization: form_value("authorization"),
      email: "ada@example.com", password: password
    }
  end

  describe "/sso/authorize" do
    context "on the default address" do
      before { host! default_host }

      it "sends a switched-on realm to its login host with the request intact" do
        authorize(client, callback, nonce: "n-1", scope: "openid")

        expect(response).to have_http_status(:found)
        expect(location.host).to eq(login_host)
        expect(location.path).to eq("/sso/authorize")
        expect(query).to eq(authorize_params(client, callback, nonce: "n-1", scope: "openid").transform_keys(&:to_s))
      end

      # Only once the client AND its redirect_uri are known good. Before that the
      # answer is the uniform 400, so the redirect cannot be used to ask which
      # clients exist.
      it "does not redirect a request whose redirect_uri is not registered" do
        authorize(client, "https://evil.example.net/cb")

        expect(response).to have_http_status(:bad_request)
        expect(response.headers["Location"]).to be_nil
      end

      it "leaves a realm with no login host exactly as it was" do
        authorize(plain_client, plain_callback)

        expect(response).to have_http_status(:see_other)
        expect(location.host).to be_nil.or eq(default_host)
        expect(location.path).to eq("/sso/login")
      end
    end

    context "on the realm's login host" do
      before { host! login_host }

      it "serves its own realm, offering the form on the same host" do
        authorize(client, callback)

        expect(response).to have_http_status(:see_other)
        expect(location.host).to be_nil.or eq(login_host)
        expect(location.path).to eq("/sso/login")
      end

      # Answered exactly as an invented client is, so a login host says nothing
      # about which other realms or clients exist.
      it "refuses another realm's client the way it refuses an unknown one" do
        authorize(plain_client, plain_callback)
        refused = [ response.status, response.body, response.headers["Location"] ]

        get "/sso/authorize", params: authorize_params(plain_client, plain_callback).merge(client_id: "no-such-app")
        unknown = [ response.status, response.body, response.headers["Location"] ]

        expect(refused).to eq(unknown)
        expect(refused.first).to eq(400)
      end
    end
  end

  describe "the login page" do
    it "redirects the default address's GET to the login host, carrying the signed request" do
      host! default_host
      token = pending_token
      get "/sso/login", params: { authorization: token }

      expect(response).to have_http_status(:see_other)
      expect(location.host).to eq(login_host)
      expect(query).to eq("authorization" => token)
    end

    # A realm with a login host takes passwords there and nowhere else -- not
    # accepted, and not forwarded either, since a 307 would re-post the password.
    it "never accepts credentials for that realm on the default address" do
      host! default_host
      # A real CSRF token for this host, from a page that does render here, so
      # it is the host rule refusing the POST and not the CSRF check.
      get "/sso/login", params: { authorization: pending_token(plain_client, plain_callback) }
      post "/sso/login", params: { authenticity_token: form_value("authenticity_token"),
                                   authorization: pending_token, email: "ada@example.com", password: password }

      expect(response).to have_http_status(:unprocessable_content)
      expect(response.headers["Location"]).to be_nil
      expect(response.headers["Set-Cookie"].to_s).not_to include(SsoCookie.cookie_name(hosted))
      expect(AuthorizationCode.count).to eq(0)
    end

    it "refuses another realm's request on a login host" do
      host! login_host
      get "/sso/login", params: { authorization: pending_token(plain_client, plain_callback) }

      expect(response).to have_http_status(:unprocessable_content)
      expect(response.body).not_to include('name="password"')
    end

    it "signs in on the login host, setting a host-only cookie there" do
      host! login_host
      sign_in_on_page

      expect(response).to have_http_status(:see_other)
      expect(location.host).to eq("a.example.com")
      expect(query["code"]).to be_present

      set_cookie = Array(response.headers["Set-Cookie"]).join("\n")
      line = set_cookie.lines.find { |l| l.start_with?("#{SsoCookie.cookie_name(hosted)}=") }
      expect(line).to be_present
      expect(line).not_to match(/domain=/i)
      expect(line).to match(%r{path=/sso}i)
    end

    # The single sign-on property, on the new host: a second application in the
    # realm gets a code from the session without a form.
    it "lets a second application in the realm through without a prompt" do
      host! login_host
      sign_in_on_page
      authorize(second_client, second_callback)

      expect(response).to have_http_status(:found)
      expect(location.host).to eq("a2.example.com")
      expect(query["code"]).to be_present
    end
  end

  describe "signing out" do
    # Sign-out arrives at /api on the default address, so it cannot clear the
    # cookie the login host holds. It does not need to: it revokes the browser
    # session that cookie points at, and the realm host's /authorize then finds
    # nothing and offers the form.
    it "ends the session the login host's cookie names" do
      host! login_host
      sign_in_on_page(second_client, second_callback)
      code = query.fetch("code")

      host! default_host
      post "/api/apps/#{second_client.client_id}/auth/token",
           params: { grant_type: "authorization_code", code: code, code_verifier: verifier,
                     redirect_uri: second_callback },
           headers: { "Origin" => "https://a2.example.com" }
      token = response.parsed_body.fetch("access_token")

      delete "/api/apps/#{second_client.client_id}/auth/sign_out",
             headers: { "Origin" => "https://a2.example.com", "Authorization" => "Bearer #{token}" }
      expect(response).to have_http_status(:ok)

      host! login_host
      authorize(client, callback)
      expect(location.path).to eq("/sso/login")
      expect(query).not_to have_key("code")
    end
  end

  describe "the password pages" do
    it "redirects forgot-password on the default address to the login host" do
      host! default_host
      get "/sso/password/forgot", params: { client_id: client.client_id }

      expect(response).to have_http_status(:see_other)
      expect(location.host).to eq(login_host)
      expect(query).to eq("client_id" => client.client_id)
    end

    it "refuses a forgot-password POST for that realm on the default address" do
      host! default_host
      get "/sso/password/forgot", params: { client_id: plain_client.client_id }
      expect do
        post "/sso/password/forgot?client_id=#{client.client_id}",
             params: { authenticity_token: form_value("authenticity_token"), email: "ada@example.com" }
      end.not_to have_enqueued_mail(IdentityMailer, :reset_password_instructions)

      expect(response).to have_http_status(:unprocessable_content)
    end

    # The counterpart, so the refusal above is shown to be able to fail.
    it "accepts a forgot-password POST on the login host" do
      host! login_host
      get "/sso/password/forgot", params: { client_id: client.client_id }
      expect do
        post "/sso/password/forgot?client_id=#{client.client_id}",
             params: { authenticity_token: form_value("authenticity_token"), email: "ada@example.com" }
      end.to have_enqueued_mail(IdentityMailer, :reset_password_instructions)
    end

    context "with a reset token" do
      let!(:raw_token) { identity.send(:set_reset_password_token) }

      # An old link carries no client_id: the token alone places it.
      it "sends a link without a client to the realm the token belongs to" do
        host! default_host
        get "/sso/password/reset/#{raw_token}"

        expect(response).to have_http_status(:see_other)
        expect(location.host).to eq(login_host)
        expect(location.path).to eq("/sso/password/reset/#{raw_token}")
      end

      it "renders the reset form on the login host" do
        host! login_host
        get "/sso/password/reset/#{raw_token}", params: { client_id: client.client_id }

        expect(response).to have_http_status(:ok)
        expect(response.body).to include('name="password"')
      end

      # The token decides whose password changes, so it decides the host too --
      # whatever client_id the link carries.
      it "refuses the reset POST on the default address" do
        host! default_host
        get "/sso/password/forgot", params: { client_id: plain_client.client_id }
        post "/sso/password/reset", params: { authenticity_token: form_value("authenticity_token"), token: raw_token,
                                              password: "A new password 99",
                                              password_confirmation: "A new password 99" }

        expect(response).to have_http_status(:unprocessable_content)
        expect(identity.reload.valid_password?(password)).to be(true)
      end

      it "refuses that realm's token on another realm's page" do
        plain.update!(login_host: "suite-b.login.test")
        host! "suite-b.login.test"
        get "/sso/password/reset/#{raw_token}", params: { client_id: plain_client.client_id }

        expect(response).to have_http_status(:unprocessable_content)
        expect(response.body).not_to include('name="password"')
      end
    end
  end

  describe "the logo" do
    let(:png) { "\x89PNG\r\n\x1A\n".b + ("\x00".b * 32) }

    before { plain_client.update_columns(theme_logo_data: png, theme_logo_content_type: "image/png") }

    it "is served on the default address" do
      host! default_host
      get "/sso/logo", params: { client_id: plain_client.client_id }

      expect(response).to have_http_status(:ok)
    end

    it "is not served for another realm on a login host" do
      host! login_host
      get "/sso/logo", params: { client_id: plain_client.client_id }

      expect(response).to have_http_status(:not_found)
    end
  end

  describe "the reset email" do
    it "links straight to the realm's login host" do
      body = IdentityMailer.reset_password_instructions(identity, "tok123").body.encoded

      expect(body).to include("https://#{login_host}/sso/password/reset/")
      expect(body).not_to include("https://identity.test/sso/password")
    end

    it "keeps a realm without one on the issuer's address" do
      body = IdentityMailer.reset_password_instructions(plain_identity, "tok123").body.encoded

      expect(body).to include("https://identity.test/sso/password/reset/")
    end
  end
end
