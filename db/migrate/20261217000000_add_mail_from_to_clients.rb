# frozen_string_literal: true

# The From address this server sends as on a client's behalf -- e.g.
# "Recipes <noreply@recipes.example>". Optional: blank means the server's own
# sender. Held here rather than in configuration because it is per client,
# and this repository is public.
class AddMailFromToClients < ActiveRecord::Migration[8.1]
  def change
    add_column :clients, :mail_from, :string
  end
end
