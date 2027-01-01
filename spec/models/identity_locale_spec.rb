# frozen_string_literal: true

require "rails_helper"

# A person's preferred language: stored as a BCP 47 tag in a canonical case,
# checked for shape only, and carried to applications as the OIDC locale claim.
RSpec.describe Identity, "locale" do
  let(:realm) { create(:realm) }

  it "stores a tag in canonical case, whatever the case or separator sent" do
    identity = create(:identity, realm: realm, locale: "ES_mx")

    expect(identity.locale).to eq("es-MX")
  end

  it "title-cases a script subtag and keeps a numeric region" do
    expect(described_class.normalize_locale_tag("zh-hant-tw")).to eq("zh-Hant-TW")
    expect(described_class.normalize_locale_tag("es-419")).to eq("es-419")
  end

  it "treats blank as unknown" do
    expect(create(:identity, realm: realm, locale: " ").locale).to be_nil
  end

  it "refuses something that is not a language tag" do
    identity = build(:identity, realm: realm, locale: "<script>")

    expect(identity).not_to be_valid
    expect(identity.errors[:locale]).to be_present
  end

  it "accepts a language no application has yet, since support is theirs to decide" do
    expect(build(:identity, realm: realm, locale: "haw")).to be_valid
  end

  describe ".locale_from_accept_language" do
    it "takes the first language, ignoring weights" do
      expect(described_class.locale_from_accept_language("fr-ca,fr;q=0.9,en;q=0.8")).to eq("fr-CA")
    end

    it "gives nil for a missing header or a bare wildcard" do
      expect(described_class.locale_from_accept_language(nil)).to be_nil
      expect(described_class.locale_from_accept_language("*")).to be_nil
    end
  end
end
