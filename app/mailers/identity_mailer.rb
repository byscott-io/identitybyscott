# frozen_string_literal: true

# This server's own mail, replacing Devise's.
#
# Devise's mailer cannot be used here at all: its views build URLs from
# devise_for routes, and this app deliberately has none. More importantly its
# links would point HERE, which is a dead end -- identity has no forms, so every
# link has to land the person back in the app they started from.
class IdentityMailer < ApplicationMailer
  def confirmation_instructions(identity, token, opts = {})
    @identity = identity
    @client = opts[:client]
    @url = app_url_for(identity, :confirmation, token)

    I18n.with_locale(language_for(identity)) do
      mail to: identity.email, from: sender_for(identity), subject: t("identity_mailer.confirmation_instructions.subject")
    end
  end

  def reset_password_instructions(identity, token, opts = {})
    @identity = identity
    @client = opts[:client]
    @url = hosted_url(:sso_password_reset_link_path, identity, token: token)

    I18n.with_locale(language_for(identity)) do
      mail to: identity.email, from: sender_for(identity), subject: t("identity_mailer.reset_password_instructions.subject")
    end
  end

  def unlock_instructions(identity, token, opts = {})
    @identity = identity
    @client = opts[:client]
    @url = app_url_for(identity, :unlock, token)

    I18n.with_locale(language_for(identity)) do
      mail to: identity.email, from: sender_for(identity), subject: t("identity_mailer.unlock_instructions.subject")
    end
  end

  # Sent when someone tries to sign up with an address that already has an
  # account. The caller is told nothing; the address owner is told what
  # happened, which is the only party with a legitimate interest.
  #
  # Delivered from a job, where Current.client is gone, so the client the
  # signup came through is passed in. Without it an identity with no
  # signup_client (one migrated in rather than signed up) has no app to link to.
  def existing_account(identity, client = nil)
    @identity = identity
    @client = client
    @url = hosted_url(:sso_password_forgot_path, identity)

    I18n.with_locale(language_for(identity)) do
      mail to: identity.email, from: sender_for(identity), subject: t("identity_mailer.existing_account.subject")
    end
  end

  private

  # Mail goes out from a job, with no browser to ask, so it follows the
  # language stored on the identity (set from the browser at signup), then US
  # English. See PageLanguage.
  def language_for(identity)
    PageLanguage.pick(identity.locale)
  end

  CONVENTIONAL_PATHS = {
    confirmation: "/confirm-email?token={token}",
    unlock: "/unlock?token={token}"
  }.freeze

  def client_for(identity)
    @client || Current.client || identity.signup_client
  end

  # Sent as the application the person is using, so recipes' mail comes from a
  # recipes address. The mail service signs for the From domain when it is
  # verified on the account and falls back to its default domain when not, so
  # an unverified address still delivers. A client with no mail_from uses this
  # server's own sender.
  def sender_for(identity)
    client_for(identity)&.mail_from.presence || Devise.mailer_sender
  end

  # Password mail links to this server's own hosted pages, not the
  # application's: the reset form takes a new password, so it lives where the
  # sign-in page does. The client only themes the page and offers the way back,
  # so a reset raised with no client at all still gets a working link.
  def hosted_url(route, identity, **query)
    client = client_for(identity)
    query = { client_id: client.client_id }.merge(query) if client
    "#{hosted_base_url(identity)}#{Rails.application.routes.url_helpers.public_send(route, query)}"
  end

  # Where this identity's realm serves its hosted pages: its login host when it
  # has one, this server's own address otherwise. The link goes straight there
  # rather than through a redirect from the default address, so the address in
  # the mail is the one a password manager has saved.
  #
  # Scheme and port follow the issuer, so a local or test issuer builds a link
  # that works locally.
  def hosted_base_url(identity)
    base = issuer_base_url
    return base unless identity.realm.hosted_login?

    uri = URI.parse(base)
    uri.host = identity.realm.login_host
    uri.path = ""
    uri.to_s
  end

  # This server's public address, which is the token issuer. Production must
  # say so; elsewhere the mailer host stands in.
  def issuer_base_url
    base = ENV.fetch("IDENTITY_ISSUER") do
      raise ArgumentError, "IDENTITY_ISSUER is not set" if Rails.env.production?

      "https://#{Rails.configuration.action_mailer.default_url_options[:host]}"
    end
    base.chomp("/")
  end

  # The current request's client, falling back to the one this identity signed
  # up through -- so a reset raised from a console or a job still produces a
  # usable link.
  def app_url_for(identity, purpose, token)
    client = client_for(identity)
    raise ArgumentError, "No client to build a #{purpose} URL from" if client.nil?

    base = client.app_base_url.to_s.chomp("/")
    raise ArgumentError, "Client #{client.client_id} has no app_base_url" if base.empty?

    template = client.url_templates[purpose.to_s].presence || CONVENTIONAL_PATHS.fetch(purpose)
    "#{base}#{template.sub('{token}', token.to_s)}"
  end
end
