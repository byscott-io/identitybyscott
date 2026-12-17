# frozen_string_literal: true

module Api
  # Email confirmation, for realms that require it. The application owns the
  # page the emailed link lands on; that page posts the token here.
  class ConfirmationsController < BaseController
    rate_limit to: 10, within: 1.minute, by: -> { request.remote_ip }, only: :create,
               with: -> { rate_limited!(retry_after: 1.minute) }
    rate_limit to: 5, within: 1.minute, by: -> { request.remote_ip }, only: :resend,
               with: -> { rate_limited!(retry_after: 1.minute) }
    rate_limit to: 3, within: 1.hour, by: -> { params[:email].to_s.downcase.strip }, only: :resend,
               with: -> { rate_limited!(retry_after: 1.hour) }

    # Redeems the emailed token.
    #
    # Looked up WITHIN the calling client's realm, so a token is only good at
    # the suite it was issued for -- a confirmation link replayed against
    # another realm's application finds nothing.
    #
    # Confirming does NOT sign the person in. The link travels by email and can
    # sit in a mailbox, a forwarded thread or a proxy log; a link that also
    # minted a session would make each of those a login. The person signs in
    # with their password next, which the application sends them to.
    def create
      identity = identity_for_token

      if identity.nil?
        render json: { error: "Invalid or expired token" }, status: :unprocessable_content
      elsif identity.confirmed? && identity.unconfirmed_email.blank?
        render json: { status: "confirmed" }
      elsif identity.confirm
        render json: { status: "confirmed" }
      else
        render json: { error: "Invalid or expired token" }, status: :unprocessable_content
      end
    end

    # Always 202, for the same reason as forgot_password: anything else says
    # whether an address exists in this realm, and needs no password to ask.
    def resend
      identity = Identity.find_for_authentication_in_realm(realm, params[:email])
      identity.send_confirmation_instructions if identity && pending_confirmation?(identity)

      render json: { status: "accepted" }, status: :accepted
    end

    private

    def identity_for_token
      token = params[:token].to_s
      return nil if token.blank?

      realm.identities.find_by(confirmation_token: token)
    end

    def pending_confirmation?(identity)
      !identity.confirmed? || identity.unconfirmed_email.present?
    end
  end
end
