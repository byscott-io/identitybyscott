# frozen_string_literal: true

require "rails_helper"

RSpec.describe "realm password policy" do
  let(:signing_key) { OpenSSL::PKey::RSA.generate(2048) }
  let(:realm) { create(:realm, require_email_confirmation: false) }
  let(:client) { create(:client, realm: realm, name: "Metrics", allowed_origins: "https://app.example.com") }
  let!(:sibling) { create(:client, realm: realm, name: "Issues") }
  let(:password) { "Abcdefg1" }
  let!(:identity) do
    create(:identity, realm: realm, signup_client: client, email: "ada@example.com",
                      password: password, confirmed_at: Time.current)
  end
  let(:origin) { { "Origin" => "https://app.example.com" } }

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

  def authed(for_identity = identity)
    origin.merge("Authorization" => "Bearer #{TokenIssuer.new(identity: for_identity, client: client).access_token}")
  end

  def decode(token)
    JWT.decode(token, signing_key.public_key, true, algorithm: "RS256", aud: client.client_id, verify_aud: true).first
  end

  describe "GET password_policy (public)" do
    it "answers the rules and the display names of every application sharing them" do
      create(:client, realm: create(:realm), name: "Elsewhere")
      get "/api/apps/#{client.client_id}/password_policy", headers: origin

      expect(response).to have_http_status(:ok)
      body = response.parsed_body
      expect(body).to include("min_length" => 8, "require_lower" => true, "require_upper" => true,
                              "require_digit" => true, "require_symbol" => false, "grace_period_days" => 30)
      expect(body["applications"]).to eq(%w[Issues Metrics])
    end

    it "carries no client_id, origin or URL" do
      get "/api/apps/#{client.client_id}/password_policy", headers: origin
      expect(response.body).not_to include(client.client_id, sibling.client_id, "https://")
    end

    it "is answered for an unknown client with 404, like every client route" do
      get "/api/apps/nope/password_policy"
      expect(response).to have_http_status(:not_found)
    end
  end

  describe "GET/PUT auth/password_policy" do
    it "says whether the signed-in person may change the rules" do
      get "/api/apps/#{client.client_id}/auth/password_policy", headers: authed
      expect(response.parsed_body["can_edit"]).to be(false)

      realm.realm_owners.create!(identity: identity)
      get "/api/apps/#{client.client_id}/auth/password_policy", headers: authed
      expect(response.parsed_body["can_edit"]).to be(true)
    end

    it "refuses a change from anybody who is not a realm owner" do
      put "/api/apps/#{client.client_id}/auth/password_policy", params: { min_length: 12 }, headers: authed

      expect(response).to have_http_status(:forbidden)
      expect(realm.reload.password_min_length).to eq(8)
    end

    it "refuses an owner of ANOTHER realm" do
      other_realm = create(:realm)
      outsider = create(:identity, realm: other_realm)
      other_realm.realm_owners.create!(identity: outsider)

      put "/api/apps/#{client.client_id}/auth/password_policy", params: { min_length: 12 }, headers: authed(outsider)
      expect(response).to have_http_status(:unauthorized)
      expect(realm.reload.password_min_length).to eq(8)
    end

    it "lets a realm owner change the rules for the whole realm" do
      realm.realm_owners.create!(identity: identity)
      put "/api/apps/#{client.client_id}/auth/password_policy",
          params: { password_policy: { min_length: 12, require_symbol: true } }, headers: authed

      expect(response).to have_http_status(:ok)
      expect(response.parsed_body).to include("min_length" => 12, "require_symbol" => true)
      expect(realm.reload.password_policy_revision).to eq(2)
    end

    it "refuses a minimum below the floor" do
      realm.realm_owners.create!(identity: identity)
      put "/api/apps/#{client.client_id}/auth/password_policy", params: { min_length: 6 }, headers: authed

      expect(response).to have_http_status(:unprocessable_content)
      expect(realm.reload.password_min_length).to eq(8)
    end

    it "needs a token" do
      put "/api/apps/#{client.client_id}/auth/password_policy", params: { min_length: 12 }, headers: origin
      expect(response).to have_http_status(:unauthorized)
    end
  end

  describe "the change-password signal at sign-in" do
    def sign_in(pass = password)
      post "/api/apps/#{client.client_id}/auth/sign_in", params: { email: "ada@example.com", password: pass },
                                                          headers: origin
    end

    it "sends nothing when the password meets the policy" do
      sign_in
      expect(response.parsed_body).not_to have_key("password_change")
      expect(decode(response.parsed_body["access_token"])).not_to have_key("password_change")
    end

    it "still signs in, and recommends a change with the deadline, once the policy is stricter" do
      realm.update_password_policy(min_length: 12)
      sign_in

      expect(response).to have_http_status(:ok)
      expect(response.parsed_body.dig("password_change", "status")).to eq("recommended")
      claim = decode(response.parsed_body["access_token"])["password_change"]
      expect(claim["status"]).to eq("recommended")
      expect(Time.iso8601(claim["deadline"])).to be_within(5.seconds).of(30.days.from_now)
    end

    it "requires the change once the grace period has passed" do
      realm.update_password_policy(min_length: 12)
      realm.update!(password_policy_changed_at: 31.days.ago)
      sign_in

      expect(response).to have_http_status(:ok)
      expect(response.parsed_body.dig("password_change", "status")).to eq("required")
    end

    it "keeps the signal on a refreshed token, which never sees a password" do
      realm.update_password_policy(min_length: 12)
      sign_in
      post "/api/apps/#{client.client_id}/auth/refresh",
           params: { refresh_token: response.parsed_body["refresh_token"] }, headers: origin

      expect(decode(response.parsed_body["access_token"]).dig("password_change", "status")).to eq("recommended")
    end

    it "records nothing on a wrong password" do
      realm.update_password_policy(min_length: 12)
      sign_in("Wrong-password-1")

      expect(identity.reload.password_policy_revision).not_to eq(realm.password_policy_revision)
    end

    it "clears once the password is changed to one that complies" do
      realm.update_password_policy(min_length: 12)
      sign_in
      put "/api/apps/#{client.client_id}/auth/change_password",
          params: { current_password: password, password: "Abcdefghijk1" }, headers: authed(identity.reload)
      expect(response).to have_http_status(:ok)

      sign_in("Abcdefghijk1")
      expect(response.parsed_body).not_to have_key("password_change")
    end
  end

  describe "new passwords must comply immediately" do
    it "refuses a change to a password that breaks the realm policy" do
      put "/api/apps/#{client.client_id}/auth/change_password",
          params: { current_password: password, password: "abcdefgh" }, headers: authed

      expect(response).to have_http_status(:unprocessable_content)
      expect(response.parsed_body["error"]).to include("uppercase", "number")
    end

    it "refuses a sign-up with a password that breaks the realm policy" do
      post "/api/apps/#{client.client_id}/auth/sign_up",
           params: { email: "new@example.com", password: "Abcdefgh", password_confirmation: "Abcdefgh" },
           headers: origin

      expect(response).to have_http_status(:unprocessable_content)
      expect(Identity.find_by(email: "new@example.com")).to be_nil
    end

    it "accepts a sign-up that meets it" do
      post "/api/apps/#{client.client_id}/auth/sign_up",
           params: { email: "new@example.com", password: "Abcdefg1", password_confirmation: "Abcdefg1" },
           headers: origin

      expect(response).to have_http_status(:success)
    end
  end
end
