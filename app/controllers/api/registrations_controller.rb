# frozen_string_literal: true

module Api
  # Self-signup. The application renders the form; this server creates the
  # identity in the realm that application belongs to.
  #
  # An admin inviting someone to an existing organisation is a different flow
  # and lives in the application: the invitation token is emailed by the
  # application, proves inbox access on its own, and grants a membership the
  # application owns. This endpoint is only for someone arriving with no
  # account.
  class RegistrationsController < BaseController
    include IssuesSessions
    # A church hall, an office or a school is ONE public address, so a per-IP
    # signup limit is a limit on the whole building. Five an hour meant the
    # sixth person in a group signing up together was refused -- and, before
    # the 429 carried a body, refused with nothing to read.
    #
    # Paired instead, the way sign_in already is: a generous per-IP bound a real
    # group does not reach, and a tight per-address one. Neither alone holds --
    # rotate addresses to beat the address limit, rotate addresses' IPs to beat
    # the IP limit -- but the pair is what makes the IP figure affordable.
    rate_limit to: 30, within: 1.hour, by: -> { request.remote_ip }, only: :create,
               with: -> { rate_limited!(retry_after: 1.hour) }
    rate_limit to: 3, within: 1.hour, by: -> { signup_params[:email].to_s.downcase.strip }, only: :create,
               with: -> { rate_limited!(retry_after: 1.hour) }

    def create
      identity = realm.identities.new(**signup_params, locale: signup_locale, signup_client: Current.client)

      return render_errors(identity) unless identity.save

      # Signing up through an application IS the decision to be enabled for
      # it -- requiring a separate grant would mean every new person
      # registers and is immediately refused. Grants gate the OTHER
      # applications in the realm, which is the case they exist for.
      #
      # Created even when confirmation is pending: the grant records who may
      # use this application, and confirmation governs when they may act on
      # it. Deferring it would leave a confirmed identity with no way in.
      identity.grants.create!(client: Current.client)

      if identity.confirmation_required?
        # Nothing is returned but an acknowledgement. The person cannot sign in
        # until they confirm, so there is no token to give them.
        render json: { status: "confirmation_sent" }, status: :accepted
      else
        render json: session_response(identity), status: :created
      end
    end

    private

    SIGNUP_FIELDS = %i[email password first_name last_name].freeze

    # The language the person's browser asks for. An application sends it
    # explicitly (navigator.language); without that, the browser's own
    # Accept-Language header says the same thing, since signup is posted from
    # the browser. An unusable tag is dropped rather than refusing the signup:
    # nobody should fail to register over a language preference.
    def signup_locale
      source = params[:user].presence || params
      tag = Identity.normalize_locale_tag(source[:locale].presence) ||
            Identity.locale_from_accept_language(request.headers["Accept-Language"])
      tag if tag&.match?(Identity::LOCALE_FORMAT) && tag.length <= 35
    end

    # Accepts core's shape -- { user: { email:, password:, ... } } -- as well as
    # a bare top-level body, the same way ProfilesController#profile_params
    # does. Reading only the top level meant every signup from a corebyscott
    # app arrived with a blank email and password, and was refused.
    def signup_params
      source = params[:user].presence || params
      source.permit(*SIGNUP_FIELDS).to_h.symbolize_keys
    end

    # An unavoidable disclosure, and worth being explicit about rather than
    # pretending otherwise.
    #
    # Where a realm requires confirmation, a taken address can be hidden: answer
    # 202 either way and let the email say "you already have an account". Where
    # it does not -- which is the fleet's own choice for self-signup, since a new
    # identity only ever reaches the empty organisation it just created -- the
    # caller is owed a token on success, so failure has to be distinguishable.
    # That makes signup a way to ask whether an address exists in this realm.
    #
    # The exposure is bounded: it says nothing about any OTHER realm, and
    # sign-in and forgot-password remain uniform, so this is the only endpoint
    # that answers the question at all.
    def render_errors(identity)
      if identity.errors.of_kind?(:email, :taken) && realm.require_email_confirmation?
        # Confirmation is on, so say nothing: the address owner gets an email
        # rather than the caller getting an answer.
        ExistingAccountNotifier.call(realm: realm, email: signup_params[:email], client: Current.client)
        return render json: { status: "confirmation_sent" }, status: :accepted
      end

      # Only where signing in would grant the application: telling someone to
      # sign in to an invite-only one sends them to a refusal.
      return render_sign_in_instead if identity.errors.of_kind?(:email, :taken) && Current.client.self_signup?

      render json: { errors: identity.errors.to_hash(true) }, status: :unprocessable_content
    end

    # The address already has an identity in this realm -- usually someone who
    # signed up through another application in the suite. Telling them only
    # "taken" left them nowhere: the way in is to sign in with that identity,
    # which grants an application open to self-signup. Says no more than the
    # "taken" answer it replaces (see render_errors).
    def render_sign_in_instead
      render json: {
        errors: { email: [ "Email already has an account here. Sign in with it instead." ] },
        sign_in_instead: true
      }, status: :unprocessable_content
    end
  end
end
