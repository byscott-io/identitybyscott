# frozen_string_literal: true

# See MailApiDelivery. Registered in every environment so the class is
# exercised by tests; only production selects it.
Rails.application.config.to_prepare do
  ActionMailer::Base.add_delivery_method :mail_api, MailApiDelivery,
                                         url: ENV.fetch("MAIL_API_URL", nil),
                                         key: ENV.fetch("MAIL_API_KEY", nil)
end
