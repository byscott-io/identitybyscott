# frozen_string_literal: true

# The person's preferred language, as a BCP 47 tag ("es-MX", "fr", "en-US").
#
# Stored as given, not narrowed to what any one application can show: an app
# that lacks es-MX shows es, then its default, and starts showing es-MX the day
# it adds it, with nothing to migrate. NULL means "not known", and an
# application then decides from the browser.
class AddLocaleToIdentities < ActiveRecord::Migration[8.1]
  def change
    add_column :identities, :locale, :string
  end
end
