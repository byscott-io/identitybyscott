# frozen_string_literal: true

require "rails_helper"

# Grants decide which applications an identity may use. Authentication says who
# someone is; a grant says where they may take that.
#
# Without this, every identity in a realm could sign in to every application in
# it, which would make a realm one blast radius rather than a shared set of
# credentials.
RSpec.describe "grants" do
  let(:signing_key) { OpenSSL::PKey::RSA.generate(2048) }
  let(:realm) { create(:realm, require_email_confirmation: false) }
  let(:client) { create(:client, realm: realm, allowed_origins: "https://app.example.com") }
  let(:other_client) { create(:client, realm: realm, allowed_origins: "https://other.example.com") }
  let(:password) { "Correct horse battery staple 1" }
  let!(:identity) do
    create(:identity, realm: realm, signup_client: client, email: "ada@example.com",
                      password: password, confirmed_at: Time.current)
  end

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

  def origin(app) = { "Origin" => app.allowed_origins_list.first }

  def sign_in(app = client, email: "ada@example.com", pass: nil)
    post "/api/apps/#{app.client_id}/auth/sign_in",
         params: { email: email, password: pass || password }, headers: origin(app)
    response.parsed_body
  end

  describe "signing in to an application the identity is not granted" do
    it "is refused, even with the correct password" do
      sign_in(other_client)

      expect(response).to have_http_status(:forbidden)
      expect(response.parsed_body["error"]).to eq("Not granted")
    end

    # Distinguishable from a bad password ON PURPOSE. The usual reason to make
    # failures uniform is to avoid revealing that an address exists -- but this
    # response is only reachable by someone who has already proved the password,
    # so it tells them nothing they did not just demonstrate they knew. Saying
    # "wrong password" here would send a person to reset a password that works.
    it "says something different from a wrong password" do
      sign_in(other_client)
      not_granted = [ response.status, response.parsed_body["error"] ]

      sign_in(client, pass: "wrong")
      bad_password = [ response.status, response.parsed_body["error"] ]

      expect(not_granted).not_to eq(bad_password)
    end

    it "issues no session" do
      expect { sign_in(other_client) }.not_to change(Session, :count)
    end
  end

  describe "signing in to a granted application" do
    it "succeeds once the grant exists" do
      create(:grant, identity: identity, client: other_client)

      body = sign_in(other_client)

      expect(response).to have_http_status(:ok)
      expect(body["access_token"]).to be_present
    end
  end

  describe "signing up" do
    # Otherwise every new person registers and is immediately refused.
    it "grants the application signed up through" do
      post "/api/apps/#{other_client.client_id}/auth/sign_up",
           params: { email: "grace@example.com", password: password, first_name: "Grace" },
           headers: origin(other_client)

      expect(response).to have_http_status(:created)
      new_identity = Identity.find_by(email: "grace@example.com")
      expect(Grant.permits?(identity: new_identity, client: other_client)).to be(true)
    end

    it "does not grant the realm's other applications" do
      post "/api/apps/#{other_client.client_id}/auth/sign_up",
           params: { email: "grace@example.com", password: password, first_name: "Grace" },
           headers: origin(other_client)

      new_identity = Identity.find_by(email: "grace@example.com")
      expect(Grant.permits?(identity: new_identity, client: client)).to be(false)
    end
  end

  # An application anyone may sign up for. Someone already in the realm cannot
  # sign up there (the address is taken), so signing in is how they start it.
  describe "an application open to self-signup" do
    before { other_client.update!(self_signup: true) }

    it "grants it to an identity from the realm that proves its password" do
      body = sign_in(other_client)

      expect(response).to have_http_status(:ok)
      expect(body["access_token"]).to be_present
      expect(Grant.permits?(identity: identity, client: other_client)).to be(true)
    end

    it "grants nothing for a wrong password" do
      expect { sign_in(other_client, pass: "wrong") }.not_to change(Grant, :count)
      expect(response).to have_http_status(:unauthorized)
    end

    it "grants nothing before the address is confirmed" do
      identity.update!(confirmed_at: nil)
      realm.update!(require_email_confirmation: true)

      expect { sign_in(other_client) }.not_to change(Grant, :count)
    end

    # Realms stay sealed: the same address in another realm is another person,
    # and this realm's open application knows nothing of them.
    it "grants nothing to the same address from another realm" do
      elsewhere = create(:realm, require_email_confirmation: false)
      outsider_client = create(:client, realm: elsewhere, allowed_origins: "https://far.example.com")
      create(:identity, realm: elsewhere, signup_client: outsider_client, email: "eve@example.com",
                        password: password, confirmed_at: Time.current)

      expect { sign_in(other_client, email: "eve@example.com") }.not_to change(Grant, :count)
      expect(response).to have_http_status(:unauthorized)
    end

    # A continuation never creates a grant, so revoking still ends a session.
    it "does not re-grant on refresh after a revocation" do
      refresh_token = sign_in(other_client)["refresh_token"]
      identity.grants.where(granted_client_id: other_client.id).destroy_all

      post "/api/apps/#{other_client.client_id}/auth/refresh",
           params: { refresh_token: refresh_token }, headers: origin(other_client)

      expect(response).to have_http_status(:unauthorized)
      expect(Grant.permits?(identity: identity, client: other_client)).to be(false)
    end

    it "leaves an invite-only application refusing" do
      other_client.update!(self_signup: false)

      sign_in(other_client)

      expect(response).to have_http_status(:forbidden)
    end
  end

  describe "signing up with an address already in the realm" do
    it "says to sign in instead where signing in would grant the application" do
      other_client.update!(self_signup: true)

      post "/api/apps/#{other_client.client_id}/auth/sign_up",
           params: { email: "ada@example.com", password: password }, headers: origin(other_client)

      expect(response).to have_http_status(:unprocessable_content)
      expect(response.parsed_body["sign_in_instead"]).to be(true)
      expect(response.parsed_body.dig("errors", "email").first).to match(/sign in/i)
    end

    it "keeps the plain answer for an invite-only application" do
      post "/api/apps/#{other_client.client_id}/auth/sign_up",
           params: { email: "ada@example.com", password: password }, headers: origin(other_client)

      expect(response).to have_http_status(:unprocessable_content)
      expect(response.parsed_body).not_to have_key("sign_in_instead")
    end
  end

  describe "revoking a grant" do
    # The point of checking on refresh as well as sign-in. Without it a live
    # session keeps minting access tokens for up to the refresh token's 30 days,
    # so the grant would be gone and the access would not.
    it "stops the existing session refreshing" do
      refresh_token = sign_in["refresh_token"]
      identity.grants.destroy_all

      post "/api/apps/#{client.client_id}/auth/refresh",
           params: { refresh_token: refresh_token }, headers: origin(client)

      expect(response).to have_http_status(:unauthorized)
    end

    it "stops further sign-ins" do
      identity.grants.destroy_all

      sign_in

      expect(response).to have_http_status(:forbidden)
    end
  end

  describe "MFA" do
    before do
      identity.update!(mfa_enabled: true, mfa_secret: ROTP::Base32.random)
      create(:grant, identity: identity, client: other_client)
    end

    # Refused BEFORE the challenge, so nobody completes a second factor only to
    # be told they were never allowed in.
    it "refuses an ungranted application without issuing a challenge" do
      identity.grants.where(granted_client_id: other_client.id).destroy_all

      body = sign_in(other_client)

      expect(response).to have_http_status(:forbidden)
      expect(body["mfa_token"]).to be_nil
    end

    it "issues a challenge for a granted application" do
      body = sign_in(other_client)

      expect(body["mfa_required"]).to be(true)
      expect(body["mfa_token"]).to be_present
    end

    # Revoked between the password and the code. Rare, but the alternative is a
    # session issued down a path that never checked.
    it "refuses at verification if the grant went away mid-flow" do
      mfa_token = sign_in(other_client)["mfa_token"]
      identity.grants.where(granted_client_id: other_client.id).destroy_all

      post "/api/apps/#{other_client.client_id}/auth/verify_mfa",
           params: { mfa_token: mfa_token, code: ROTP::TOTP.new(identity.mfa_secret).now },
           headers: origin(other_client)

      expect(response).to have_http_status(:forbidden)
    end
  end
end
