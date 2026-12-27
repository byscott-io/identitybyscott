# frozen_string_literal: true

module Api
  # GET /api/apps/:client_id/password_policy -- the realm's password rules.
  #
  # Unauthenticated on purpose: a sign-up or reset form needs them before
  # anybody is signed in, to show a checklist. Nothing here is secret -- the
  # rules, the grace period, and the DISPLAY names of the applications sharing
  # them, so a form can say whose sign-in this is. Never a client_id, origin
  # or URL. The realm still comes from the client in the path, as everywhere.
  class PasswordPoliciesController < BaseController
    def show
      render json: realm.public_password_policy
    end
  end
end
