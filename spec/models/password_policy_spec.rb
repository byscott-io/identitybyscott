# frozen_string_literal: true

require "rails_helper"

RSpec.describe PasswordPolicy do
  fixture = JSON.parse(Rails.root.join("spec/fixtures/password_policy_cases.json").read)

  describe "the shared fixture corebyscott mirrors" do
    fixture.fetch("cases").each do |c|
      it "#{c['policy']}: #{c['password'].inspect} breaks #{c['violations'].inspect}" do
        policy = described_class.new(**fixture.dig("policies", c["policy"]).symbolize_keys)

        expect(policy.violations(c["password"])).to eq(c["violations"])
      end
    end
  end

  it "defaults to 8 characters with lowercase, uppercase and a number" do
    expect(described_class.default.to_h).to eq(
      min_length: 8, require_lower: true, require_upper: true, require_digit: true, require_symbol: false
    )
  end

  it "has a message for every rule" do
    policy = described_class.default
    expect(described_class::RULES.map { |r| policy.message_for(r.to_s) }).to all(be_present)
  end
end

RSpec.describe Realm, "password policy" do
  let(:realm) { create(:realm) }

  it "starts every realm on the default policy" do
    expect(realm.password_policy.to_h).to eq(PasswordPolicy::DEFAULTS)
  end

  it "refuses a minimum below the floor or above bcrypt's ceiling" do
    expect(realm.update_password_policy(min_length: 7)).to be(false)
    expect(realm.reload.password_min_length).to eq(8)
    expect(realm.update_password_policy(min_length: 73)).to be(false)
  end

  it "starts a new revision and grace period only when something changed" do
    realm.update!(password_policy_changed_at: 1.year.ago)
    expect { realm.update_password_policy(min_length: 8) }.not_to(change { realm.reload.password_policy_revision })

    expect { realm.update_password_policy(min_length: "12", require_symbol: "true") }
      .to change { realm.reload.password_policy_revision }.by(1)
    expect(realm.password_policy_changed_at).to be_within(5.seconds).of(Time.current)
    expect(realm.password_policy.to_h).to include(min_length: 12, require_symbol: true)
  end

  it "ignores attributes that are not rules" do
    realm.update_password_policy(key: "hijacked", min_length: 10)
    expect(realm.reload.key).not_to eq("hijacked")
  end

  it "admits only identities of its own realm as owners" do
    other = create(:identity)
    expect(realm.realm_owners.build(identity: other)).not_to be_valid
  end

  # Belt and braces: even a row that slipped past validation must not make an
  # identity from another realm an owner here.
  it "never counts an identity from another realm as an owner" do
    other = create(:identity)
    realm.realm_owners.new(identity: other).save!(validate: false)

    expect(realm.owned_by?(other)).to be(false)
  end
end

RSpec.describe Identity, "password policy" do
  let(:realm) { create(:realm) }

  def build_with(password)
    build(:identity, realm: realm, password: password)
  end

  it "lets the floor go down to 8 characters" do
    expect(build_with("Abcdefg1")).to be_valid
    expect(build_with("Abcde1f")).not_to be_valid
  end

  it "refuses a new password that breaks the realm policy, naming each rule" do
    identity = build_with("abcdefgh")
    expect(identity).not_to be_valid
    expect(identity.errors[:password]).to contain_exactly(
      "must include an uppercase letter", "must include a number"
    )
  end

  it "follows the realm's own rules, not a fixed set" do
    realm.update_password_policy(require_upper: false, require_digit: false)
    expect(build_with("abcdefgh")).to be_valid
  end

  it "still caps the password at 72 bytes" do
    expect(build_with("Ab1#{'日' * 24}")).not_to be_valid
  end

  it "does not demand a password on an unrelated update" do
    identity = create(:identity, realm: realm)
    realm.update_password_policy(min_length: 40)
    identity = Identity.find(identity.id) # reload keeps the in-memory password
    identity.update(first_name: "Ada")
    expect(identity.errors.full_messages).to eq([])
  end

  describe "the recorded verdict and the change signal" do
    let!(:identity) { create(:identity, realm: realm, password: "Abcdefg1") }

    it "records that a newly set password complies, and so sends no signal" do
      expect(identity.password_meets_policy).to be(true)
      expect(identity.password_policy_revision).to eq(realm.password_policy_revision)
      expect(identity.password_change_signal).to be_nil
    end

    it "treats a verdict from an older revision as unknown, not non-compliant" do
      realm.update_password_policy(min_length: 12)
      expect(identity.reload.password_change_signal).to be_nil
    end

    it "recommends a change during the grace period once a sign-in shows the password falls short" do
      realm.update_password_policy(min_length: 12)
      identity.reload.record_password_policy_verdict!("Abcdefg1")

      signal = identity.password_change_signal
      expect(signal[:status]).to eq("recommended")
      expect(Time.iso8601(signal[:deadline])).to be_within(5.seconds).of(30.days.from_now)
    end

    it "requires the change after the grace period" do
      realm.update_password_policy(min_length: 12)
      identity.reload.record_password_policy_verdict!("Abcdefg1")

      deadline = realm.reload.password_change_deadline
      expect(identity.password_change_signal(now: deadline + 1.minute)[:status]).to eq("required")
      expect(identity.password_change_signal(now: deadline)[:status]).to eq("required")
      expect(identity.password_change_signal(now: deadline - 1.minute)[:status]).to eq("recommended")
    end

    it "forgets a non-compliant verdict once the policy changes again, until the next sign-in" do
      realm.update_password_policy(min_length: 12)
      identity.reload.record_password_policy_verdict!("Abcdefg1")
      realm.update_password_policy(min_length: 9)

      expect(identity.reload.password_change_signal).to be_nil
    end

    it "clears the signal once a compliant password is set" do
      realm.update_password_policy(min_length: 12)
      identity.reload.record_password_policy_verdict!("Abcdefg1")
      identity.update!(password: "Abcdefghijk1", password_confirmation: "Abcdefghijk1")

      expect(identity.reload.password_change_signal).to be_nil
    end

    it "keeps an imported hash unknown rather than guessing" do
      imported = create(:identity, realm: realm)
      imported.update_columns(password_policy_revision: nil, password_meets_policy: nil) # rubocop:disable Rails/SkipsModelValidations
      expect(imported.password_change_signal).to be_nil

      imported.update_columns(password_policy_revision: realm.password_policy_revision) # rubocop:disable Rails/SkipsModelValidations
      expect(imported.reload.password_change_signal).to be_nil
    end

    it "stores nothing about the password beyond the verdict" do
      expect(Identity.column_names.grep(/password/)).to contain_exactly(
        "encrypted_password", "reset_password_token", "reset_password_sent_at",
        "password_policy_revision", "password_meets_policy"
      )
    end
  end
end
