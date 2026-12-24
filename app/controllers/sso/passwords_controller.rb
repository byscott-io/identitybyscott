# frozen_string_literal: true

module Sso
  # The hosted forgot-password and reset-password pages.
  #
  # Here rather than in each application for the same reason as the sign-in
  # page: the reset form takes a new password, and a password typed into an
  # application's origin is one that application's XSS can steal. It also
  # means every application has the pages, whether or not it built its own.
  #
  #   GET  /sso/password/forgot?client_id=  -> the email form, linked from the
  #                                            sign-in page
  #   POST /sso/password/forgot?client_id=  -> sends the reset mail; answers the
  #                                            same whether or not the address
  #                                            exists, like the API
  #   GET  /sso/password/reset?client_id=&token=  -> the new-password form, the
  #                                                  emailed link
  #   POST /sso/password/reset?client_id=   -> sets it
  #
  # A reset signs nobody in. The realm session is only ever established in
  # reply to a credential submission on the sign-in page, so the person is sent
  # back to their application to sign in with the new password.
  #
  # client_id is read from the query string, a named source, never `params`.
  # It chooses the realm for the forgot form, and the theme and the way back
  # for both; it grants nothing. The reset itself is decided by the token alone.
  class PasswordsController < ActionController::Base
    include HostedPage

    # The forgot form needs no password, so it is the easiest door to abuse.
    # Matches the credential API's limits for the same request.
    rate_limit to: 5, within: 1.minute, by: -> { request.remote_ip }, only: :create,
               with: -> { too_many_requests }
    rate_limit to: 3, within: 1.hour, by: -> { params[:email].to_s.downcase.strip }, only: :create,
               with: -> { too_many_requests }
    rate_limit to: 10, within: 1.minute, by: -> { request.remote_ip }, only: :update,
               with: -> { too_many_requests }

    before_action :load_client

    def new
      return render_unknown_client if @client.nil?

      render :new
    end

    # Always the same page, whether or not the address exists in this realm:
    # anything else turns this into a way to ask which realm an address belongs
    # to.
    def create
      return render_unknown_client if @client.nil?

      # Current.client is how the queued mail learns which application to
      # theme and send as; see Identity#send_devise_notification.
      Current.client = @client
      identity = Identity.find_for_authentication_in_realm(@client.realm, params[:email])
      identity&.send_reset_password_instructions

      render :sent
    end

    def edit
      @token = (request.path_parameters[:token] || request.query_parameters["token"]).to_s
      return render_bad_link if @token.blank?

      render :edit
    end

    def update
      @token = request.request_parameters["token"].to_s
      return render_bad_link if @token.blank?

      if params[:password].to_s != params[:password_confirmation].to_s
        @error = :mismatch
        return render :edit, status: :unprocessable_content
      end

      identity = Identity.reset_password_by_token(
        reset_password_token: @token,
        password: params[:password],
        password_confirmation: params[:password_confirmation]
      )

      # Devise answers an unknown token with an unsaved record, and an expired
      # one with the real record; both carry an error on the token itself. A
      # good token with a rejected password carries the password's errors.
      return render_bad_link if !identity.persisted? || identity.errors[:reset_password_token].any?

      if identity.errors.any?
        @error = :invalid_password
        @messages = identity.errors.full_messages_for(:password)
        return render :edit, status: :unprocessable_content
      end

      # Someone who can read the inbox has proved more than a password would;
      # leaving them locked out after a successful reset helps nobody.
      identity.unlock_access! if identity.access_locked?

      # The way back only for an application in this person's own realm. The
      # client_id came from a URL, so it is checked rather than trusted.
      @return_url = @client.app_base_url.presence if @client && @client.realm_id == identity.realm_id
      render :done
    end

    private

    def load_client
      client_id = request.query_parameters["client_id"].to_s
      @client = client_id.present? ? Client.active.find_by(client_id: client_id) : nil
      @theme = @client ? Theme.resolve(@client) : Theme::DEFAULTS
      @logo_owner = @client && Theme.resolve_logo(@client)
    end

    # No application, so no realm to look the address up in. A dead end, like
    # the sign-in page's expired notice: the application links here with its
    # own client_id.
    def render_unknown_client
      render :unknown_client, status: :unprocessable_content
    end

    def render_bad_link
      render :bad_link, status: :unprocessable_content
    end

    # The forms keep the application in the query string, so each POST reads
    # it from the same named source as the GET.
    def client_query
      @client ? { client_id: @client.client_id } : {}
    end
    helper_method :client_query
  end
end
