# frozen_string_literal: true

# Which host a hosted page may be served on, for a given realm.
#
# A realm may have a login host of its own (`realms.login_host`) so that
# password managers save one password per realm. Once it does, that host is the
# ONLY place its login and password pages render:
#
#   * on the realm's own login host        -- served
#   * on this server's default address     -- a GET is redirected to the login
#                                             host with its path and query
#                                             intact; anything else is refused
#   * on ANOTHER realm's login host        -- refused, answered the way an
#                                             unknown client is
#
# Never a fallback to the default address. A fallback is the path that gets hit
# by the one request nobody tested, and the point of the switch is that a realm
# has exactly one place a password is typed into.
#
# A realm with no login host is served wherever it was before -- the default
# address -- so this changes nothing until a realm is switched on, and clearing
# the column is the rollback.
#
# The host is only ever compared with stored values. An unrecognised Host header
# resolves to no realm, which is the default behaviour; a recognised one can only
# NARROW what is served, never widen it, because every answer above still
# starts from the client the request presents.
module RealmHost
  extend ActiveSupport::Concern

  private

  # The realm whose login host this request arrived on, or nil.
  def host_realm
    return @host_realm if defined?(@host_realm)

    @host_realm = Realm.for_login_host(request.host)
  end

  # :serve, :redirect or :refuse, for a page belonging to this realm.
  def realm_host_placement(realm)
    if host_realm
      realm.id == host_realm.id ? :serve : :refuse
    elsif realm.hosted_login?
      :redirect
    else
      :serve
    end
  end

  # The same request, on the realm's login host. Path and query are carried
  # whole, so every parameter the default address received -- state, the PKCE
  # challenge, a signed pending authorization -- reaches the login host
  # unchanged and is validated there again from scratch.
  def url_on_login_host(realm)
    "#{request.protocol}#{realm.login_host}#{request.port_string}#{request.fullpath}"
  end

  def redirect_to_login_host(realm, status: :see_other)
    redirect_to url_on_login_host(realm), allow_other_host: true, status: status
  end

  def log_refused_on_login_host(realm)
    Rails.logger.info(
      "[identity] refused on login host #{request.host}: realm #{realm.key} is served elsewhere"
    )
  end
end
