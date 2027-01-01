# frozen_string_literal: true

require "rails_helper"

RSpec.describe PageLanguage do
  describe ".pick" do
    it "takes the first candidate this server has" do
      expect(described_class.pick("de", "fr", "es")).to eq("fr")
    end

    it "narrows a regional tag to the language" do
      expect(described_class.pick("es-MX")).to eq("es")
      expect(described_class.pick("fr_ca")).to eq("fr")
    end

    it "falls back to US English" do
      expect(described_class.pick(nil, "", "de", "zz-Latn")).to eq("en")
    end

    it "ignores what is not a language tag" do
      expect(described_class.pick("../es", "es;drop", "<fr>")).to eq("en")
    end
  end

  describe ".from_accept_language" do
    it "orders by q, then by position" do
      expect(described_class.from_accept_language("de;q=0.5, fr-CA, es;q=0.9"))
        .to eq(%w[fr-CA es de])
    end

    it "drops q=0 and the wildcard" do
      expect(described_class.from_accept_language("fr;q=0, *, es")).to eq(%w[es])
    end

    it "is empty for no header" do
      expect(described_class.from_accept_language(nil)).to eq([])
    end
  end

  describe ".clean_ui_locales" do
    it "keeps well-formed tags, normalized, in order" do
      expect(described_class.clean_ui_locales("fr-ca  es")).to eq("fr-CA es")
    end

    it "drops malformed tags and caps the count" do
      expect(described_class.clean_ui_locales("<x> es ../fr")).to eq("es")
      expect(described_class.clean_ui_locales("en " * 20).split.size).to eq(PageLanguage::MAX_UI_LOCALES)
    end

    it "is nil for nothing usable" do
      expect(described_class.clean_ui_locales("<x>")).to be_nil
      expect(described_class.clean_ui_locales(%w[es])).to be_nil
    end
  end

  describe "the password rules" do
    let(:policy) { PasswordPolicy.new(min_length: 12, require_lower: false, require_upper: false, require_digit: true, require_symbol: false) }

    it "describes and reports them in the current language" do
      I18n.with_locale(:es) do
        expect(policy.descriptions).to eq([ "Al menos 12 caracteres", "Un número" ])
        expect(policy.message_for("min_length")).to eq("debe tener al menos 12 caracteres")
      end
    end
  end
end
