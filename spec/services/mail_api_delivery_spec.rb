# frozen_string_literal: true

require "rails_helper"

RSpec.describe MailApiDelivery do
  let(:delivery) { described_class.new(url: "https://mail.example.test/client_api", key: "k-test") }
  let(:http) { instance_double(Net::HTTP) }
  let(:sent) { [] }

  let(:message) do
    Mail.new do
      from "Recipes <noreply@recipes.example.com>"
      to "Ada <ada@example.com>"
      subject "Confirm your email address"
      text_part { body "plain body" }
      html_part do
        content_type "text/html; charset=UTF-8"
        body "<p>html body</p>"
      end
    end
  end

  def stub_response(response)
    allow(Net::HTTP).to receive(:start).and_yield(http)
    allow(http).to receive(:request) do |request|
      sent << request
      response
    end
  end

  it "posts the message to the API's emails endpoint with the key" do
    stub_response(Net::HTTPCreated.new("1.1", "201", "Created"))

    delivery.deliver!(message)

    request = sent.first
    expect(request.uri.to_s).to eq("https://mail.example.test/client_api/emails")
    expect(request["Authorization"]).to eq("Bearer k-test")

    body = JSON.parse(request.body)
    expect(body["email_type_key"]).to eq("transactional")
    expect(body["email"]).to include(
      "to_email" => "ada@example.com", "to_name" => "Ada",
      "from_email" => "noreply@recipes.example.com", "from_name" => "Recipes",
      "subject" => "Confirm your email address",
      "body_text" => "plain body", "body_html" => "<p>html body</p>"
    )
  end

  # A refused message must fail its job, not be recorded as sent.
  it "raises when the API refuses" do
    stub_response(Net::HTTPUnauthorized.new("1.1", "401", "Unauthorized"))

    expect { delivery.deliver!(message) }.to raise_error(MailApiDelivery::DeliveryError, /401/)
  end

  it "raises rather than sending when unconfigured" do
    expect { described_class.new(url: nil, key: nil).deliver!(message) }
      .to raise_error(MailApiDelivery::DeliveryError, /not configured/)
  end

  it "is registered as an ActionMailer delivery method" do
    expect(ActionMailer::Base.delivery_methods).to include(mail_api: described_class)
  end
end
