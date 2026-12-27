# frozen_string_literal: true

# An identity allowed to change settings that bind its WHOLE realm -- today,
# the password requirements.
#
# A separate grant from anything an application knows about. An application's
# own "admin" is an admin of one account in one application; a realm's
# password policy binds every person in every application of the realm, so an
# application admin must not be able to change it. Only an operator creates
# these rows (rake identity:realm:owner), and an owner must be an identity of
# the same realm, enforced rather than assumed.
class RealmOwner < ApplicationRecord
  belongs_to :realm
  belongs_to :identity

  validates :identity_id, uniqueness: { scope: :realm_id }
  validate :identity_in_realm

  private

  def identity_in_realm
    return if identity.nil? || identity.realm_id == realm_id

    errors.add(:identity, "must belong to the same realm")
  end
end
