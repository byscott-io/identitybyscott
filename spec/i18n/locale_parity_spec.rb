# frozen_string_literal: true

require "rails_helper"

# English fills any gap in another language silently, so a missing key or a
# dropped %{placeholder} would ship unnoticed. Every key in identity.en.yml
# must exist in each sibling, with the same placeholders.
RSpec.describe "locale parity" do # rubocop:disable RSpec/DescribeClass
  def flatten(hash, prefix = nil)
    hash.flat_map do |key, value|
      path = [ prefix, key ].compact.join(".")
      value.is_a?(Hash) ? flatten(value, path).to_a : [ [ path, value ] ]
    end.to_h
  end

  def load_locale(lang)
    flatten(YAML.load_file(Rails.root.join("config/locales/identity.#{lang}.yml")).fetch(lang))
  end

  def placeholders(text) = text.to_s.scan(/%\{\w+\}/).sort

  let(:english) { load_locale("en") }

  (I18n.available_locales.map(&:to_s) - [ "en" ]).each do |lang|
    describe lang do
      let(:other) { load_locale(lang) }

      it "has exactly the English keys" do
        expect(other.keys).to match_array(english.keys)
      end

      it "keeps every placeholder" do
        mismatched = english.reject { |key, text| placeholders(text) == placeholders(other[key]) }
        expect(mismatched.keys).to be_empty
      end

      it "translates rather than copies" do
        copied = english.select { |key, text| other[key] == text && text.to_s.length > 3 }
        expect(copied.keys).to be_empty
      end
    end
  end
end
