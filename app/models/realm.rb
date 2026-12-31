# frozen_string_literal: true

# A suite: a set of applications that share identities.
#
# Realms are fully isolated. An identity in one has no knowledge of the other,
# and the same email address is a DIFFERENT identity in each -- different
# password, different MFA, different sub.
class Realm < ApplicationRecord
  include Themed

  has_many :identities, dependent: :restrict_with_error
  has_many :clients, dependent: :restrict_with_error
  has_many :realm_owners, dependent: :destroy

  validates :password_min_length, numericality: { only_integer: true,
                                                  in: PasswordPolicy::MIN_LENGTH_RANGE }

  POLICY_COLUMNS = PasswordPolicy::RULES.to_h { |rule| [ rule, :"password_#{rule}" ] }.freeze

  # The password requirements every application in this realm shares.
  def password_policy
    PasswordPolicy.new(**POLICY_COLUMNS.transform_values { |column| public_send(column) })
  end

  # Changing the policy starts a new revision and a new grace period. A
  # verdict recorded against an older revision no longer says anything about
  # the current rules, so it reads as unknown until the next sign-in.
  #
  # Returns false, with errors, when an attribute is invalid.
  def update_password_policy(attributes)
    attributes = attributes.to_h.symbolize_keys.slice(*PasswordPolicy::RULES)
    assign_attributes(attributes.to_h { |rule, value| [ POLICY_COLUMNS.fetch(rule), cast_policy_value(rule, value) ] })
    return true unless changed?

    self.password_policy_revision += 1
    self.password_policy_changed_at = Time.current
    save
  end

  def password_change_deadline
    password_policy_changed_at + PasswordPolicy::GRACE_PERIOD
  end

  def owned_by?(identity)
    identity.present? && identity.realm_id == id && realm_owners.exists?(identity_id: identity.id)
  end

  # What any visitor may see: the rules, and which applications share them.
  # Display names only, never a client_id, origin or URL.
  def public_password_policy
    password_policy.to_h.merge(
      applications: clients.active.order(:name).pluck(:name),
      grace_period_days: PasswordPolicy::GRACE_PERIOD.in_days.to_i
    )
  end

  validates :key, presence: true, uniqueness: true,
                  format: { with: /\A[a-z0-9][a-z0-9_-]*\z/,
                            message: "must be lowercase letters, digits, hyphen or underscore" }
  validates :name, presence: true

  # Whether applications in this realm may use single sign-on.
  #
  # Off everywhere until deliberately turned on. A realm answers "are these
  # the same humans?", and sharing an identity does not oblige a suite to
  # share a browser session: a realm with one application gains nothing, and
  # the cost -- a session at this server, which must then be revocable
  # alongside every refresh token -- is only worth paying where people move
  # between applications.
  #
  # Nothing reads this yet. /authorize will, and must enforce it SERVER-side:
  # an application that could opt itself in by editing a URL would make the
  # control decorative.
  def sso?
    sso_enabled?
  end

  # A login host: the hostname this realm's hosted login and password pages are
  # served on, in place of this server's own address. Optional; nil keeps the
  # realm on the default address, exactly as before.
  #
  # Why a realm would want one: password managers save a login by web address,
  # so realms that all share this server's hostname look like one site with
  # several passwords for the same email. A host per realm gives each its own.
  #
  # Per REALM, never per application. The realm session is a host-only cookie,
  # so a host per application would be a separate session per application and
  # single sign-on would stop.
  #
  # Lowercase letters, digits, hyphens and dots, at least two labels. Not a URL:
  # the scheme and port follow the request, so this is only ever a hostname.
  LOGIN_HOST_FORMAT = /\A(?=.{1,253}\z)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/

  normalizes :login_host, with: ->(host) { host.to_s.strip.downcase.presence }

  validates :login_host, uniqueness: true, format: { with: LOGIN_HOST_FORMAT }, allow_nil: true
  validate :login_host_is_not_the_default_host

  def hosted_login?
    login_host.present?
  end

  # The realm whose login host a request arrived on, or nil for any other host
  # -- this server's own address included.
  #
  # The host is only ever compared with stored values, never trusted as a
  # parameter: an unrecognised Host header resolves to nil, which is the
  # default behaviour, and a recognised one can only narrow what is served
  # (see RealmHost).
  def self.for_login_host(host)
    host = host.to_s.downcase
    return nil if host.empty?

    find_by(login_host: host)
  end

  # This server's own hostname, from the issuer. A realm whose login host was
  # set to it would claim every request on the default address, and every other
  # realm's sign-in would be refused there.
  def self.default_host
    issuer = ENV.fetch("IDENTITY_ISSUER", nil)
    issuer.present? ? URI.parse(issuer).host&.downcase : nil
  rescue URI::InvalidURIError
    nil
  end

  # Resolve a realm from the client_id a request presents. The ONLY way a realm
  # is ever determined: it is never read from a parameter, because an app that
  # could send realm=church could claim any realm and the isolation would be
  # decorative.
  def self.for_client_id(client_id)
    Client.active.find_by(client_id: client_id)&.realm
  end

  private

  def login_host_is_not_the_default_host
    return if login_host.nil?
    return unless login_host == self.class.default_host

    errors.add(:login_host, "cannot be this server's own address")
  end

  def cast_policy_value(rule, value)
    return value.to_i if rule == :min_length && value.to_s.match?(/\A\d+\z/)
    return value if rule == :min_length

    ActiveModel::Type::Boolean.new.cast(value) == true
  end
end
