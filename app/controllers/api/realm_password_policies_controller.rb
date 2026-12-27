# frozen_string_literal: true

module Api
  # GET/PUT /api/apps/:client_id/auth/password_policy
  #
  # Reading tells a signed-in person the rules and whether THEY may change
  # them (can_edit). Changing them is for a realm owner only (RealmOwner),
  # because the policy binds every person in every application of the realm.
  # Being an admin inside some application is deliberately not enough: that
  # is a role in one account of one application, which this server does not
  # know about and must not be asked to trust.
  class RealmPasswordPoliciesController < AuthenticatedController
    rate_limit to: 10, within: 1.minute, by: -> { token_rate_limit_key }, only: :update,
               with: -> { rate_limited!(retry_after: 1.minute) }

    def show
      render json: policy_body
    end

    def update
      unless realm.owned_by?(current_identity)
        return render json: { error: "Only an owner of this sign-in can change its password requirements." },
                      status: :forbidden
      end

      if realm.update_password_policy(policy_params)
        render json: policy_body
      else
        render json: { error: realm.errors.full_messages.join(", ") }, status: :unprocessable_content
      end
    end

    private

    def policy_body
      realm.public_password_policy.merge(
        can_edit: realm.owned_by?(current_identity),
        changed_at: realm.password_policy_changed_at.utc.iso8601
      )
    end

    def policy_params
      source = params[:password_policy].presence || params
      source.permit(*PasswordPolicy::RULES).to_h
    end
  end
end
