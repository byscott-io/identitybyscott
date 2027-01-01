# frozen_string_literal: true

# A person, within one realm.
#
# The uuid primary key is the OIDC `sub` and the only cross-app key for a
# person. Email is a mutable attribute and is never used as a key.
#
# Devise is included for its MODEL modules only. There is no devise_for, no
# Devise controller and no view: the credential endpoints are this app's own
# API, because consuming apps build their own forms and post to it.
class Identity < ApplicationRecord
  devise :database_authenticatable, :recoverable, :confirmable, :lockable

  belongs_to :realm
  has_many :sessions, dependent: :destroy
  has_many :sso_sessions, dependent: :destroy
  has_many :authorization_codes, dependent: :destroy
  has_many :grants, dependent: :destroy
  has_many :granted_clients, through: :grants, source: :client
  belongs_to :signup_client, class_name: "Client", optional: true

  validates :email, presence: true,
                    uniqueness: { scope: :realm_id, case_sensitive: false },
                    format: { with: URI::MailTo::EMAIL_REGEXP }

  # Password rules, deliberately explicit rather than via Devise's :validatable,
  # which would also add a second email-format validation alongside the one
  # above.
  #
  # MINIMUM 8, the NIST 800-63B floor, and only a floor. Above it the realm's
  # owner governs: Realm#password_policy sets the length and any character
  # requirements, and every new, reset or changed password must meet it. A
  # password set before a stricter policy keeps working; sign-in reports that
  # it needs changing instead (see #password_change_signal).
  #
  # MAXIMUM 72 BYTES, and this one is not arbitrary: bcrypt silently truncates
  # at 72 bytes. Without this, a 100-character passphrase would have its last 28
  # bytes ignored with nothing to say so, and two different long passphrases
  # sharing a prefix would both unlock the account.
  PASSWORD_RANGE = PasswordPolicy::MIN_LENGTH_RANGE

  validates :password,
            length: { minimum: PASSWORD_RANGE.min },
            if: :password_required?

  validate :password_meets_realm_policy, if: :password_required?

  # A password that has just passed validation meets the current policy, so
  # the verdict is recorded with it.
  before_save :record_policy_verdict_for_new_password, if: :will_save_change_to_encrypted_password?

  # Checked in BYTES, not characters, which Rails' length validator cannot do.
  # bcrypt truncates at 72 BYTES, so a 25-character passphrase of multi-byte
  # characters is already over the limit while looking comfortably short -- and
  # a character-based maximum would pass it straight through to be silently cut.
  validate :password_within_bcrypt_limit, if: :password_required?

  validates :password, confirmation: true, if: :password_required?

  before_validation :normalize_email
  before_validation :normalize_locale

  # A BCP 47 language tag: a 2-3 letter language, then optional script,
  # region or variant subtags ("en", "es-MX", "zh-Hant-TW"). Only the shape
  # is checked. Whether a language is supported is each application's
  # question, and the answer changes as they add translations.
  LOCALE_FORMAT = /\A[a-z]{2,3}(-[A-Za-z0-9]{2,8})*\z/
  validates :locale, format: { with: LOCALE_FORMAT }, length: { maximum: 35 }, allow_nil: true

  # The first language of an Accept-Language header ("fr-CA,fr;q=0.9" is
  # fr-CA), or nil when it names none or only "*".
  def self.locale_from_accept_language(header)
    tag = header.to_s.split(",").map { |part| part.split(";").first.to_s.strip }.find { |t| t.present? && t != "*" }
    normalize_locale_tag(tag)
  end

  # "ES_mx" and "es-mx" are both es-MX: the language lower-case, a 2-letter
  # or 3-digit region upper-case, a 4-letter script title-case, the rest as
  # given. Returns nil for a blank tag.
  def self.normalize_locale_tag(tag)
    parts = tag.to_s.strip.tr("_", "-").split("-")
    return nil if parts.empty?

    [ parts.first.downcase, *parts.drop(1).map { |part| normalize_subtag(part) } ].join("-")
  end

  def self.normalize_subtag(part)
    case part
    when /\A[A-Za-z]{2}\z/, /\A\d{3}\z/ then part.upcase
    when /\A[A-Za-z]{4}\z/ then part.capitalize
    else part
    end
  end
  private_class_method :normalize_subtag

  # Devise looks an identity up by its authentication_keys GLOBALLY. That is
  # wrong here: email is unique per realm, so a global lookup would find an
  # identity from another realm and authenticate against the wrong suite.
  #
  # The realm is always known before a credential is checked -- it is resolved
  # from the request's client_id -- so scope the lookup to it.
  def self.find_for_authentication_in_realm(realm, email)
    return nil if realm.nil? || email.blank?

    realm.identities.find_by("lower(email) = ?", email.to_s.downcase.strip)
  end

  # Devise's own extension point, consulted in BOTH places that matter: whether
  # to send the confirmation email, and whether to let an unconfirmed identity
  # sign in. One override covers both.
  #
  # Overriding active_for_authentication? instead is the common mistake -- it
  # blocks the sign-in but still mails every new identity a link it does not
  # need.
  def confirmation_required?
    realm.require_email_confirmation? && super
  end

  # --- Password policy --------------------------------------------------------

  # Called wherever this server sees the plaintext of an EXISTING password --
  # a successful sign-in. Records only whether it meets the realm's current
  # policy. Nothing about the password itself is kept.
  def record_password_policy_verdict!(password)
    revision = realm.password_policy_revision
    meets = realm.password_policy.satisfied_by?(password)
    return if password_policy_revision == revision && password_meets_policy == meets

    update_columns(password_policy_revision: revision, password_meets_policy: meets) # rubocop:disable Rails/SkipsModelValidations
  end

  # What an application is told about this identity's password, or nil.
  #
  #   { status: "recommended" | "required", deadline: <iso8601> }
  #
  # nil both when the password is known to comply and when nothing is known --
  # a verdict from an older policy revision says nothing about the current one,
  # and an application must not nag somebody on a guess.
  def password_change_signal(now: Time.current)
    return nil unless password_meets_policy == false
    return nil unless password_policy_revision == realm.password_policy_revision

    deadline = realm.password_change_deadline
    { status: now < deadline ? "recommended" : "required", deadline: deadline.utc.iso8601 }
  end

  # Re-confirmation on email change follows the same realm setting.
  def reconfirmable?
    realm.require_email_confirmation?
  end

  # Accepting an invitation proves inbox access -- the token was delivered to
  # that address and only someone who can read it could present it -- so
  # confirmation is earned by that flow rather than asked for separately.
  def confirm_by_invitation!
    return true if confirmed?

    update_columns(confirmed_at: Time.current, confirmation_token: nil) # rubocop:disable Rails/SkipsModelValidations
  end

  # Every notification goes through this app's own mailer, never Devise's.
  #
  # Devise's mailer cannot work here -- its views build URLs from devise_for
  # routes, and this app has none -- and it should not: its links would point at
  # this server, which has no forms. Each link has to land the person back in
  # the app they started from, which only IdentityMailer knows how to build.
  # Mail goes out from a job, where Current.client is gone, so the client the
  # request came through travels with it. Without it an identity with no
  # signup_client (one migrated in rather than signed up) has no app to link
  # to, and the mail fails in the job instead of being sent.
  def send_devise_notification(notification, *args)
    opts = args.extract_options!
    opts = opts.merge(client: Current.client) if Current.client && !opts.key?(:client)
    IdentityMailer.public_send(notification, self, *args, opts).deliver_later
  end

  # --- MFA (TOTP) -------------------------------------------------------------

  # Verified with a drift window, because phone clocks are not accurate and a
  # code rejected for being a few seconds old is indistinguishable, to the
  # person typing it, from a broken feature.
  TOTP_DRIFT = 30

  def verify_totp(code)
    return false if mfa_secret.blank? || code.blank?

    ROTP::TOTP.new(mfa_secret, issuer: "identitybyscott")
              .verify(code.to_s.gsub(/\s/, ""), drift_behind: TOTP_DRIFT, drift_ahead: TOTP_DRIFT)
              .present?
  end

  # Backup codes are stored as digests, never in the clear. A stolen database
  # dump must not yield usable second factors.
  def backup_code_digests
    JSON.parse(backup_codes.presence || "[]")
  rescue JSON::ParserError
    []
  end

  # Consumed on use. A reusable backup code is a permanent second factor that
  # cannot be revoked without regenerating the whole set.
  def consume_backup_code!(code)
    normalized = code.to_s.strip.downcase
    return false if normalized.blank?

    digest = Digest::SHA256.hexdigest(normalized)
    remaining = backup_code_digests
    return false unless remaining.delete(digest)

    update_columns(backup_codes: remaining.to_json) # rubocop:disable Rails/SkipsModelValidations
    true
  end

  def full_name
    [ first_name, last_name ].compact_blank.join(" ").presence
  end

  private

  # Required on create, and on any change. Not on an unrelated update, which
  # would make every profile edit demand a password.
  def password_required?
    return true if new_record?

    password.present? || password_confirmation.present?
  end

  def password_within_bcrypt_limit
    return if password.blank?
    return if password.bytesize <= PASSWORD_RANGE.max

    errors.add(:password,
               "is too long (maximum #{PASSWORD_RANGE.max} bytes; " \
               "#{password.bytesize} given). bcrypt ignores anything beyond that.")
  end

  # One error per broken rule, so a form can say exactly what is missing.
  def password_meets_realm_policy
    return if password.nil? || realm.nil?

    policy = realm.password_policy
    policy.violations(password).each do |violation|
      # The floor's own length error already says "too short"; do not say it twice.
      next if violation == "min_length" && password.length < PASSWORD_RANGE.min

      errors.add(:password, policy.message_for(violation))
    end
  end

  def record_policy_verdict_for_new_password
    return if realm.nil?

    # A hash written directly (an import) has no plaintext to judge: unknown.
    if password.nil?
      self.password_policy_revision = nil
      self.password_meets_policy = nil
    else
      self.password_policy_revision = realm.password_policy_revision
      self.password_meets_policy = realm.password_policy.satisfied_by?(password)
    end
  end

  def normalize_locale
    self.locale = self.class.normalize_locale_tag(locale)
  end

  def normalize_email
    self.email = email.to_s.downcase.strip if email.present?
  end
end
