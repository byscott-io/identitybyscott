# frozen_string_literal: true

# A realm may have its own hostname for the hosted login and password pages.
#
# Password managers save a login by web address. With every realm on this
# server's one hostname, the same email with a different password per realm
# looks like several logins for one site. A host per realm gives each realm its
# own saved password, shared by every application in it.
#
# NULL means "no login host": the realm is served on this server's own address,
# exactly as before. Setting it is the switch, a data change rather than a
# deploy, and clearing it is the rollback.
class AddLoginHostToRealms < ActiveRecord::Migration[8.1]
  def change
    add_column :realms, :login_host, :string
    add_index :realms, :login_host, unique: true, where: "login_host IS NOT NULL"
  end
end
