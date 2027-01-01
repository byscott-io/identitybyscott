# frozen_string_literal: true

# Which language the hosted pages and this server's mail are shown in (#872).
#
# The languages this server HAS are I18n.available_locales (see
# config/application.rb); everything else is a preference, matched against
# them by narrowing a tag until it fits ("es-MX", then "es"). Nothing fitting
# means the default, US English.
module PageLanguage
  MAX_UI_LOCALES = 5

  def self.available = I18n.available_locales.map(&:to_s)
  def self.default = I18n.default_locale.to_s

  # The first candidate this server can show, else the default. Candidates
  # may be nil, tags, or arrays of tags.
  def self.pick(*candidates)
    among = available
    candidates.flatten.each do |candidate|
      found = match(candidate, among)
      return found if found
    end
    default
  end

  def self.match(tag, among = available)
    tag = Identity.normalize_locale_tag(tag)
    return nil if tag.nil? || tag.length > 35 || !tag.match?(Identity::LOCALE_FORMAT)

    parts = tag.downcase.split("-")
    parts.size.downto(1).each do |n|
      found = among.find { |have| have.downcase == parts.first(n).join("-") }
      return found if found
    end
    nil
  end

  # Accept-Language as tags, most preferred first. A q of 0 means "not this",
  # and "*" names nothing.
  def self.from_accept_language(header)
    entries = header.to_s.split(",").first(20).each_with_index.filter_map do |part, index|
      tag, *params = part.split(";").map(&:strip)
      next if tag.blank? || tag == "*"

      q = params.find { |p| p.start_with?("q=") }&.delete_prefix("q=")&.to_f || 1.0
      [ tag, q, index ] if q.positive?
    end
    entries.sort_by { |_, q, index| [ -q, index ] }.map(&:first)
  end

  # OIDC's ui_locales: space-separated tags, most preferred first. Only
  # well-formed tags survive, so what is signed into a pending authorization
  # is always this server's own clean statement.
  def self.clean_ui_locales(value)
    return nil unless value.is_a?(String)

    tags = value.split.first(MAX_UI_LOCALES).filter_map do |tag|
      normalized = Identity.normalize_locale_tag(tag)
      normalized if normalized && normalized.length <= 35 && normalized.match?(Identity::LOCALE_FORMAT)
    end
    tags.join(" ").presence
  end
end
