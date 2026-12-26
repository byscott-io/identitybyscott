# frozen_string_literal: true

# Whether anyone may sign up for this application by themselves. Where it is on,
# an identity that already exists in the realm and signs in here is granted it,
# the same as if it had signed up through it. Off (the default) keeps the
# application invite-only: a grant is a deliberate step.
class AddSelfSignupToClients < ActiveRecord::Migration[8.1]
  def change
    add_column :clients, :self_signup, :boolean, default: false, null: false
  end
end
