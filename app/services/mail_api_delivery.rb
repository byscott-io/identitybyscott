# frozen_string_literal: true

require "net/http"

# An ActionMailer delivery method that hands each message to an HTTP mail API
# rather than speaking SMTP.
#
# Why not the mail service's own client library: that package is served from a
# private registry, and this repository is public, so it could never hold the
# token needed to install it. The API surface used here is one POST, which is
# cheaper to own than to depend on.
#
# The request shape is { email: { to_email, from_email, subject, body_html,
# body_text, ... }, email_type_key: } with a Bearer key. The service signs each
# message for the domain of its From address when that domain is verified on
# the account, and otherwise falls back to the account default -- so a client's
# mail_from that is not yet verified still delivers, just less aligned.
#
# Configured from the environment (MAIL_API_URL, MAIL_API_KEY), never committed.
# A missing setting raises at delivery time rather than at boot, so a
# development machine with no mail service still boots and tests still run.
class MailApiDelivery
  class DeliveryError < StandardError; end

  EMAIL_TYPE = "transactional"
  TIMEOUT_SECONDS = 15

  attr_accessor :settings

  def initialize(settings = {})
    @settings = settings
  end

  def deliver!(mail)
    from = Array(mail[:from]&.addrs).first
    raise DeliveryError, "message has no From address" if from.nil?

    Array(mail[:to]&.addrs).each do |recipient|
      post(payload_for(mail, from, recipient))
    end
  end

  private

  def payload_for(mail, from, recipient)
    {
      email: {
        to_email: recipient.address,
        to_name: recipient.display_name,
        from_email: from.address,
        from_name: from.display_name,
        subject: mail.subject,
        body_html: part_body(mail, "text/html"),
        body_text: part_body(mail, "text/plain")
      }.compact,
      email_type_key: EMAIL_TYPE
    }
  end

  def part_body(mail, mime_type)
    part = if mail.multipart?
             mail.all_parts.find { |p| p.mime_type == mime_type }
    elsif mail.mime_type == mime_type
             mail
    end
    part&.decoded
  end

  def post(payload)
    uri = URI.join("#{setting(:url).chomp('/')}/", "emails")
    request = Net::HTTP::Post.new(uri)
    request["Authorization"] = "Bearer #{setting(:key)}"
    request["Content-Type"] = "application/json"
    request.body = payload.to_json

    response = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https",
                                                   open_timeout: TIMEOUT_SECONDS,
                                                   read_timeout: TIMEOUT_SECONDS) do |http|
      http.request(request)
    end

    # Raised, so the delivery job fails visibly and retries, rather than a
    # refused message being recorded as sent. The body is not included: it can
    # echo the recipient address, and the status is enough to act on.
    return if response.is_a?(Net::HTTPSuccess)

    raise DeliveryError, "mail API answered #{response.code}"
  end

  def setting(name)
    settings[name].presence || raise(DeliveryError, "mail API #{name} is not configured")
  end
end
