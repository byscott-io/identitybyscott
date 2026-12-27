# frozen_string_literal: true

require "rails_helper"

RSpec.describe "Email confirmation" do
  let(:realm) { create(:realm, require_email_confirmation: true) }
  let(:client) { create(:client, realm: realm, allowed_origins: "https://app.example.com") }
  let(:headers) { { "Origin" => "https://app.example.com" } }

  after { Current.reset }

  def unconfirmed_identity(in_realm: realm, email: "new@example.com")
    identity = build(:identity, realm: in_realm, email: email, signup_client: client)
    identity.skip_confirmation_notification!
    identity.save!
    identity
  end

  def confirm(token)
    post "/api/apps/#{client.client_id}/auth/confirm_email", params: { token: token }, headers: headers, as: :json
  end

  describe "POST auth/confirm_email" do
    # End to end, with the token the EMAIL carries rather than the column, so
    # the spec fails if what is stored ever stops being what is sent (Devise
    # versions that store only a digest of it, for instance).
    it "confirms with the token from the emailed link" do
      emailed = nil
      allow(IdentityMailer).to receive(:confirmation_instructions).and_wrap_original do |original, *args|
        emailed = args[1]
        original.call(*args)
      end

      post "/api/apps/#{client.client_id}/auth/sign_up",
           params: { user: { email: "fresh@example.com", password: "Correct horse battery staple 1" } },
           headers: headers, as: :json
      expect(response).to have_http_status(:accepted)
      expect(emailed).to be_present

      confirm(emailed)

      expect(response).to have_http_status(:ok)
      expect(realm.identities.find_by(email: "fresh@example.com")).to be_confirmed
    end

    it "confirms the identity the token belongs to" do
      identity = unconfirmed_identity

      confirm(identity.confirmation_token)

      expect(response).to have_http_status(:ok)
      expect(response.parsed_body["status"]).to eq("confirmed")
      expect(identity.reload).to be_confirmed
    end

    # Confirming must not be a login: the link sits in a mailbox.
    it "returns no token" do
      confirm(unconfirmed_identity.confirmation_token)

      expect(response.parsed_body.keys).to eq([ "status" ])
    end

    it "answers a second click as confirmed" do
      identity = unconfirmed_identity
      confirm(identity.confirmation_token)

      confirm(identity.confirmation_token)

      expect(response).to have_http_status(:ok)
    end

    it "refuses an unknown token" do
      confirm("nope")

      expect(response).to have_http_status(:unprocessable_content)
    end

    it "refuses a token from ANOTHER realm" do
      other = unconfirmed_identity(in_realm: create(:realm, require_email_confirmation: true))

      confirm(other.confirmation_token)

      expect(response).to have_http_status(:unprocessable_content)
      expect(other.reload).not_to be_confirmed
    end

    it "refuses an expired token" do
      identity = unconfirmed_identity
      identity.update_columns(confirmation_sent_at: 4.days.ago) # rubocop:disable Rails/SkipsModelValidations

      confirm(identity.confirmation_token)

      expect(response).to have_http_status(:unprocessable_content)
      expect(identity.reload).not_to be_confirmed
    end
  end

  describe "POST auth/resend_confirmation" do
    def resend(email)
      post "/api/apps/#{client.client_id}/auth/resend_confirmation", params: { email: email },
                                                                    headers: headers, as: :json
    end

    it "sends a new link to an unconfirmed identity" do
      unconfirmed_identity

      expect { resend("new@example.com") }
        .to have_enqueued_mail(IdentityMailer, :confirmation_instructions)
      expect(response).to have_http_status(:accepted)
    end

    it "answers an unknown address identically, sending nothing" do
      expect { resend("nobody@example.com") }.not_to have_enqueued_mail
      expect(response).to have_http_status(:accepted)
    end

    it "sends nothing to an already-confirmed identity" do
      create(:identity, realm: realm, email: "done@example.com", confirmed_at: Time.current)

      expect { resend("done@example.com") }.not_to have_enqueued_mail
    end
  end
end
