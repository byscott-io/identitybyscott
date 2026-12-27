# frozen_string_literal: true

# Password requirements belong to the realm, because the realm is what shares a
# password: every application in it signs people in with the same one.
#
# Existing realms take the default policy here, which is the retroactive part.
# password_policy_changed_at starts the grace period for anybody whose current
# password does not meet it -- they are told at sign-in and have thirty days.
class AddPasswordPolicyToRealms < ActiveRecord::Migration[8.1]
  def up
    change_table :realms, bulk: true do |t|
      t.integer :password_min_length, null: false, default: 8
      t.boolean :password_require_lower, null: false, default: true
      t.boolean :password_require_upper, null: false, default: true
      t.boolean :password_require_digit, null: false, default: true
      t.boolean :password_require_symbol, null: false, default: false
      t.integer :password_policy_revision, null: false, default: 1
      t.datetime :password_policy_changed_at, null: false, default: -> { "CURRENT_TIMESTAMP" }
    end

    # The verdict of the last time this server saw the password in plaintext,
    # against the realm policy revision in force then. Not the password, not a
    # hash of it and none of its characteristics: only "met it" or "did not".
    # Kept because a token minted on refresh or through single sign-on never
    # sees a password, and must still carry the change-password signal.
    change_table :identities, bulk: true do |t|
      t.integer :password_policy_revision
      t.boolean :password_meets_policy
    end

    create_table :realm_owners, id: :uuid do |t|
      t.references :realm, type: :uuid, null: false, foreign_key: true
      t.references :identity, type: :uuid, null: false, foreign_key: true
      t.timestamps
    end
    add_index :realm_owners, %i[realm_id identity_id], unique: true
  end

  def down
    drop_table :realm_owners
    change_table :identities, bulk: true do |t|
      t.remove :password_policy_revision, :password_meets_policy
    end
    change_table :realms, bulk: true do |t|
      t.remove :password_min_length, :password_require_lower, :password_require_upper,
               :password_require_digit, :password_require_symbol,
               :password_policy_revision, :password_policy_changed_at
    end
  end
end
