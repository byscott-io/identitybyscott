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

    mail to: identity.email, from: sender_for(identity), subject: "Confirm your email address"
  end

  def reset_password_instructions(identity, token, opts = {})
    @identity = identity
    @client = opts[:client]
    @url = app_url_for(identity, :password_reset, token)

    mail to: identity.email, from: sender_for(identity), subject: "Reset your password"
  end

  def unlock_instructions(identity, token, opts = {})
    @identity = identity
    @client = opts[:client]
    @url = app_url_for(identity, :unlock, token)

    mail to: identity.email, from: sender_for(identity), subject: "Unlock your account"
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
    @url = app_url_for(identity, :password_reset, "")

    mail to: identity.email, from: sender_for(identity), subject: "Someone tried to create an account with your email"
  end

  private

  CONVENTIONAL_PATHS = {
    confirmation: "/confirm-email?token={token}",
    password_reset: "/reset-password?token={token}",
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
