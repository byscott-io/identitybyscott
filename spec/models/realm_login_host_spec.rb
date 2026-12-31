# frozen_string_literal: true

require "rails_helper"

RSpec.describe Realm, "login host" do
  around do |example|
    ENV["IDENTITY_ISSUER"] = "https://identity.test"
    example.run
  ensure
    ENV.delete("IDENTITY_ISSUER")
  end

  it "is optional, and a blank value means none" do
    realm = create(:realm, login_host: "  ")

    expect(realm.login_host).to be_nil
    expect(realm).not_to be_hosted_login
  end

  it "is stored lowercase and stripped" do
    expect(create(:realm, login_host: " Suite.Login.Test ").login_host).to eq("suite.login.test")
  end

  it "must be a hostname, not a URL" do
    %w[https://suite.login.test suite.login.test:443 suite.login.test/sso localhost -bad.login.test].each do |value|
      expect(build(:realm, login_host: value)).not_to be_valid, value
    end
  end

  it "belongs to one realm only" do
    create(:realm, login_host: "suite.login.test")

    expect(build(:realm, login_host: "suite.login.test")).not_to be_valid
  end

  # Set to this server's own address, a realm would claim every request on the
  # default host, and every other realm's sign-in would be refused there.
  it "cannot be this server's own address" do
    realm = build(:realm, login_host: "identity.test")

    expect(realm).not_to be_valid
    expect(realm.errors[:login_host]).to be_present
  end

  it "resolves a request host to its realm, case-insensitively" do
    realm = create(:realm, login_host: "suite.login.test")

    expect(described_class.for_login_host("SUITE.login.test")).to eq(realm)
    expect(described_class.for_login_host("other.login.test")).to be_nil
    expect(described_class.for_login_host("")).to be_nil
  end
end
