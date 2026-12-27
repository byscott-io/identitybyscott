# frozen_string_literal: true

require "rails_helper"

# The hosted forgot-password and reset-password pages. Hosted here, like the
# sign-in page, because the reset form takes a new password.
RSpec.describe "the hosted password pages" do
  include ActiveSupport::Testing::TimeHelpers

  let(:realm) { create(:realm, require_email_confirmation: false, sso_enabled: true) }
  let(:client) do
    create(:client, realm: realm, app_base_url: "https://app.example.com",
                    redirect_uris: "https://app.example.com/auth/callback")
  end
  let!(:identity) do
    create(:identity, realm: realm, signup_client: nil, email: "ada@example.com",
                      password: "Correct horse battery staple 1", confirmed_at: Time.current)
  end

  around do |example|
    ENV["IDENTITY_ISSUER"] = "https://identity.test"
    example.run
  ensure
    ENV.delete("IDENTITY_ISSUER")
    Current.reset
  end

  # The CSRF cookie comes from rendering a form, as it would in a browser.
  def csrf_token
    get "/sso/password/forgot", params: { client_id: client.client_id }
    response.body[/name="authenticity_token" value="([^"]+)"/, 1]
  end

  def forgot(email, token: csrf_token)
    post "/sso/password/forgot?client_id=#{client.client_id}",
         params: { email: email, authenticity_token: token }
  end

  def reset(raw, password, confirmation = password, token: csrf_token)
    post "/sso/password/reset?client_id=#{client.client_id}",
         params: { token: raw, password: password, password_confirmation: confirmation, authenticity_token: token }
  end

  describe "the forgot page" do
    it "is linked from the sign-in page" do
      pending_token = PendingAuthorization.encode(
        client_id: client.client_id, redirect_uri: "https://app.example.com/auth/callback",
        state: "s", code_challenge: "c" * 43, nonce: nil, scope: "openid"
      )

      get "/sso/login", params: { authorization: pending_token }

      expect(response.body).to include("/sso/password/forgot?client_id=#{client.client_id}")
      expect(response.body).to include("Forgot password?")
    end

    it "ships the same locked-down policy as the sign-in page" do
      get "/sso/password/forgot", params: { client_id: client.client_id }

      expect(response).to have_http_status(:ok)
      csp = response.headers["Content-Security-Policy"]
      expect(csp).to include("script-src 'none'", "frame-ancestors 'none'", "form-action 'self'")
      expect(response.headers["Cache-Control"]).to include("no-store")
      expect(response.headers["Referrer-Policy"]).to eq("no-referrer")
      # The theme's custom properties come through ERB escaping unchanged.
      expect(response.body).to include("--identity-primary: #1f2937;", "--identity-radius: 8px;")
    end

    it "emails a link to this server's reset page, from the job" do
      forgot("ada@example.com")
      Current.reset # a production job starts with no Current
      perform_enqueued_jobs

      expect(response).to have_http_status(:ok)
      mail = ActionMailer::Base.deliveries.last
      expect(mail&.to).to eq([ "ada@example.com" ])
      expect(mail.text_part.body.to_s)
        .to match(%r{https://identity\.test/sso/password/reset/[^/?]+\?client_id=#{client.client_id}\s})
    end

    it "answers the same for an unknown address and one in another realm" do
      create(:identity, realm: create(:realm), email: "elsewhere@example.com")

      forgot("ada@example.com")
      known = response.body.gsub(/(?:value|nonce)="[^"]+"/, "")

      [ "nobody@example.com", "elsewhere@example.com" ].each do |email|
        forgot(email)
        expect(response.body.gsub(/(?:value|nonce)="[^"]+"/, "")).to eq(known)
      end
    end

    it "sends nothing for an address in another realm" do
      stranger = create(:identity, realm: create(:realm), email: "elsewhere@example.com")

      forgot("elsewhere@example.com")

      expect(stranger.reload.reset_password_token).to be_nil
    end

    it "refuses a submission this browser was not given" do
      forgot("ada@example.com", token: "forged")

      expect(response).to have_http_status(:unprocessable_content)
      expect(identity.reload.reset_password_token).to be_nil
    end

    it "is a dead end with no application to say which realm" do
      get "/sso/password/forgot"

      expect(response).to have_http_status(:unprocessable_content)
    end
  end

  describe "the reset page" do
    let(:raw) { identity.send_reset_password_instructions }

    it "sets the new password and offers the way back to sign in, without signing in" do
      reset(raw, "A brand new passphrase 2")

      expect(response).to have_http_status(:ok)
      expect(identity.reload.valid_password?("A brand new passphrase 2")).to be(true)
      expect(response.body).to include("https://app.example.com")
      expect(response.cookies.keys.grep(/sso/i)).to be_empty
    end

    it "opens from the emailed link, token in the path, and still from the older query link" do
      [ "/sso/password/reset/#{raw}?client_id=#{client.client_id}",
        "/sso/password/reset?client_id=#{client.client_id}&token=#{raw}" ].each do |link|
        get link

        expect(response).to have_http_status(:ok)
        expect(response.body).to include(%(name="token" value="#{raw}"))
      end
    end

    # No script on the page, so the realm's rules are listed for the person
    # typing, and checked on submit.
    it "lists the realm's password requirements and enforces them" do
      client.realm.update_password_policy(min_length: 10, require_symbol: true)
      get "/sso/password/reset/#{raw}?client_id=#{client.client_id}"

      expect(response.body).to include("At least 10 characters", "A symbol", %(minlength="10"))

      reset(raw, "Abcdefghi1")
      expect(response).to have_http_status(:unprocessable_content)
      expect(response.body).to include("must include a symbol")
    end

    it "clears a lock" do
      identity.lock_access!(send_instructions: false)

      reset(raw, "A brand new passphrase 2")

      expect(identity.reload.access_locked?).to be(false)
    end

    it "refuses passwords that do not match" do
      reset(raw, "A brand new passphrase 2", "something else entirely")

      expect(response).to have_http_status(:unprocessable_content)
      expect(identity.reload.valid_password?("A brand new passphrase 2")).to be(false)
    end

    it "refuses a password the rules reject, and says why" do
      reset(raw, "short")

      expect(response).to have_http_status(:unprocessable_content)
      expect(response.body).to include("Password")
      expect(identity.reload.valid_password?("short")).to be(false)
    end

    it "refuses an unknown token" do
      reset("not-a-token", "A brand new passphrase 2")

      expect(response).to have_http_status(:unprocessable_content)
      expect(response.body).to include("invalid or has expired")
    end

    it "refuses an expired token" do
      token = raw
      travel_to(1.year.from_now) { reset(token, "A brand new passphrase 2") }

      expect(response).to have_http_status(:unprocessable_content)
      expect(response.body).to include("invalid or has expired")
      expect(identity.reload.valid_password?("A brand new passphrase 2")).to be(false)
    end

    it "offers no way back to an application in another realm" do
      outsider = create(:client, realm: create(:realm), app_base_url: "https://elsewhere.example.com")

      post "/sso/password/reset?client_id=#{outsider.client_id}",
           params: { token: raw, password: "A brand new passphrase 2",
                     password_confirmation: "A brand new passphrase 2", authenticity_token: csrf_token }

      expect(response).to have_http_status(:ok)
      expect(response.body).not_to include("https://elsewhere.example.com")
    end
  end
end
