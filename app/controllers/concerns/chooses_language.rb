# frozen_string_literal: true

# The hosted pages in the visitor's language (#872): the ui_locales the
# application asked for, carried inside the signed pending authorization, then
# the browser's Accept-Language, then US English. See PageLanguage.
module ChoosesLanguage
  extend ActiveSupport::Concern

  included do
    # Prepended, so the language is set before CSRF and rate limiting run and
    # the pages they render read in it too.
    prepend_around_action :in_chosen_language
  end

  private

  def in_chosen_language(&)
    response.set_header("Content-Language", chosen_language)
    response.set_header("Vary", [ response.get_header("Vary"), "Accept-Language" ].compact.join(", "))
    I18n.with_locale(chosen_language, &)
  end

  def chosen_language
    @chosen_language ||= PageLanguage.pick(
      requested_ui_locales,
      PageLanguage.from_accept_language(request.get_header("HTTP_ACCEPT_LANGUAGE"))
    )
  end

  def requested_ui_locales
    token = params[:authorization]
    return [] unless token.is_a?(String)

    PendingAuthorization.decode(token)[:ui_locales].to_s.split
  rescue PendingAuthorization::Invalid
    []
  end
end
