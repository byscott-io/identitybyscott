# frozen_string_literal: true

require "rails_helper"

# Confirmation and unlock links land the person back in the APP they started
# from. Password links go to this server's own hosted pages, because the reset
# form takes a new password and belongs where the sign-in page is.
RSpec.describe IdentityMailer do
  let(:client) { create(:client, app_base_url: "https://app.example.com/") }
  let(:identity) { create(:identity, realm: client.realm, signup_client: client) }

  around do |example|
    ENV["IDENTITY_ISSUER"] = "https://identity.test"
    example.run
  ensure
    ENV.delete("IDENTITY_ISSUER")
  end

  after { Current.reset }

  describe "link targets" do
    it "points a reset at this server's hosted page, naming the app" do
      mail = described_class.reset_password_instructions(identity, "tok123")

      expect(mail.body.encoded).to include("https://identity.test/sso/password/reset/tok123?client_id=#{client.client_id}\"")
    end

    it "names the client passed with the mail in preference to the signup one" do
      other = create(:client, realm: client.realm, app_base_url: "https://other.example.com")

      mail = described_class.reset_password_instructions(identity, "tok123", client: other)

      expect(mail.text_part.body.to_s).to include("/reset/tok123?client_id=#{other.client_id}")
    end

    it "still sends a working reset link with no client at all" do
      identity.update!(signup_client: nil)

      mail = described_class.reset_password_instructions(identity, "tok123")

      expect(mail.text_part.body.to_s).to include("https://identity.test/sso/password/reset/tok123")
    end

    it "points a confirmation at the app" do
      mail = described_class.confirmation_instructions(identity, "tok123")

      expect(mail.body.encoded).to include("https://app.example.com/confirm-email?token=tok123")
    end

    it "honours a per-app path override" do
      client.update!(url_templates: { "confirmation" => "/account/confirm/{token}" })

      mail = described_class.confirmation_instructions(identity, "tok123")

      expect(mail.body.encoded).to include("https://app.example.com/account/confirm/tok123")
    end

    it "refuses to send an app link it cannot build" do
      client.update_columns(app_base_url: nil)
      Current.client = nil

      expect { described_class.confirmation_instructions(identity, "tok").body }
        .to raise_error(ArgumentError, /app_base_url/)
    end
  end

  # Transactional mail is this server's entire user-visible output, and
  # HTML-only hurts deliverability.
  describe "format" do
    it "sends both a text and an HTML part" do
      mail = described_class.reset_password_instructions(identity, "tok123")

      expect(mail).to be_multipart
      expect(mail.parts.map(&:mime_type)).to include("text/plain", "text/html")
    end

    it "puts the link in the text part too" do
      mail = described_class.reset_password_instructions(identity, "tok123")
      text = mail.parts.find { |part| part.mime_type == "text/plain" }

      expect(text.body.encoded).to include("tok123")
    end
  end

  describe "sender" do
    it "sends as the client's mail_from" do
      client.update!(mail_from: "Recipes <noreply@recipes.example.com>")

      mail = described_class.confirmation_instructions(identity, "tok123")

      expect(mail.from).to eq([ "noreply@recipes.example.com" ])
      expect(mail[:from].display_names).to eq([ "Recipes" ])
    end

    it "falls back to the server's own sender when the client has none" do
      mail = described_class.confirmation_instructions(identity, "tok123")

      expect(mail.from).to eq([ Devise.mailer_sender ])
    end
  end

  # Mail goes from a job with no browser to ask, so it follows the language
  # stored on the identity, then US English.
  describe "language" do
    it "writes in the identity's stored language" do
      identity.update!(locale: "fr-CA")
      mail = described_class.reset_password_instructions(identity, "tok", client: client)
      expect(mail.subject).to eq("Réinitialisez votre mot de passe")
      expect(mail.text_part.body.to_s).to include("Si ce n'était pas vous")
      expect(mail.html_part.body.to_s).to include('<html lang="fr">')
    end

    it "writes in US English for a language it does not have" do
      identity.update!(locale: "de")
      expect(described_class.unlock_instructions(identity, "tok", client: client).subject).to eq("Unlock your account")
    end
  end
end
