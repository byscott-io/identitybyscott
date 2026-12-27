# frozen_string_literal: true

# A realm's password requirements, and the one place that checks a password
# against them.
#
# Deliberately small. corebyscott mirrors this check in JavaScript so a form can
# show a live checklist, and the two are held together by a shared fixture file
# (spec/fixtures/password_policy_cases.json) that both test suites run. Change
# a rule here and that fixture, and the mirror, in the same change.
#
# Length is counted in CHARACTERS (Unicode code points), which is what a person
# typing a password counts. The 72-BYTE bcrypt ceiling is a separate check on
# Identity, because it is a property of the hash rather than a requirement
# anybody sets.
class PasswordPolicy
  # The floor no realm can go below, and the ceiling bcrypt imposes.
  MIN_LENGTH_RANGE = 8..72

  # How long somebody whose password stopped meeting the policy may keep using
  # it, counted from the moment the policy took effect.
  GRACE_PERIOD = 30.days

  DEFAULTS = {
    min_length: 8,
    require_lower: true,
    require_upper: true,
    require_digit: true,
    require_symbol: false
  }.freeze

  RULES = DEFAULTS.keys.freeze

  # Unicode-aware so a person typing in their own script is not refused for
  # having "no lowercase letter". A symbol is anything that is not a letter, a
  # number or whitespace.
  PATTERNS = {
    require_lower: /\p{Ll}/,
    require_upper: /\p{Lu}/,
    require_digit: /\p{Nd}/,
    require_symbol: /[^\p{L}\p{N}\s]/
  }.freeze

  attr_reader(*RULES)

  def self.default
    new(**DEFAULTS)
  end

  def initialize(min_length:, require_lower:, require_upper:, require_digit:, require_symbol:)
    @min_length = min_length.to_i
    @require_lower = require_lower == true
    @require_upper = require_upper == true
    @require_digit = require_digit == true
    @require_symbol = require_symbol == true
  end

  # The rules this password breaks, by name. Empty means it meets the policy.
  def violations(password)
    password = password.to_s
    broken = []
    broken << "min_length" if password.length < min_length
    PATTERNS.each do |rule, pattern|
      broken << rule.to_s if public_send(rule) && !pattern.match?(password)
    end
    broken
  end

  def satisfied_by?(password)
    violations(password).empty?
  end

  def to_h
    RULES.index_with { |rule| public_send(rule) }
  end

  MESSAGES = {
    "min_length" => ->(policy) { "must be at least #{policy.min_length} characters" },
    "require_lower" => ->(_) { "must include a lowercase letter" },
    "require_upper" => ->(_) { "must include an uppercase letter" },
    "require_digit" => ->(_) { "must include a number" },
    "require_symbol" => ->(_) { "must include a symbol" }
  }.freeze

  def message_for(violation)
    MESSAGES.fetch(violation).call(self)
  end

  # Plain-language requirements, for the hosted reset page, which has no script
  # and so cannot show a live checklist.
  def descriptions
    lines = [ "At least #{min_length} characters" ]
    lines << "A lowercase letter" if require_lower
    lines << "An uppercase letter" if require_upper
    lines << "A number" if require_digit
    lines << "A symbol" if require_symbol
    lines
  end
end
