# frozen_string_literal: true

require 'spec_helper'

RSpec.describe NostrZap::Zap::RequestValidator do
  subject(:validator) { described_class.new(zap_request_json, verify_signatures: false) }

  let :valid_event do
    pubkey = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
    created_at = 1_609_459_200
    kind = 9734
    tags = [
      ['p', 'b' * 64],
      ['relays', 'wss://relay1.example.com', 'wss://relay2.example.com'],
      %w[amount 21000]
    ]
    content = ''

    serialized = [0, pubkey, created_at, kind, tags, content].to_json
    event_id = Digest::SHA256.hexdigest(serialized)

    {
      'id' => event_id,
      'pubkey' => pubkey,
      'created_at' => created_at,
      'kind' => kind,
      'tags' => tags,
      'content' => content,
      'sig' => 'a' * 128
    }
  end

  let(:zap_request_json) { valid_event.to_json }

  describe '#valid?' do
    context 'with a valid zap request' do
      it 'returns true' do
        expect(validator.valid?).to be(true)
      end

      it 'has no errors' do
        validator.valid?
        expect(validator.errors).to be_empty
      end
    end

    context 'with invalid JSON' do
      let(:zap_request_json) { 'not valid json' }

      it 'returns false' do
        expect(validator.valid?).to be(false)
      end

      it 'adds an error about invalid JSON' do
        validator.valid?
        expect(validator.errors.first).to match(/Invalid JSON/)
      end
    end

    invalid_byte = "\xFF".b
    {
      'an invalid UTF-8 byte in content' => [{ 'content' => 'marker' }, invalid_byte],
      'an invalid UTF-8 byte in an object key' => [{ 'marker' => true }, invalid_byte],
      'an invalid UTF-8 byte in a 64-character pubkey' => [{ 'pubkey' => "#{'a' * 63}marker" }, invalid_byte],
      'an unpaired Unicode surrogate in content' => [{ 'content' => 'marker' }, '\uDC00'],
      'an invalid UTF-8 byte in a tag' => [
        { 'tags' => [['p', 'b' * 64], ['relays', 'wss://relay.example.com/marker']] }, invalid_byte
      ]
    }.each do |description, (fields, replacement)|
      context "with #{description}" do
        let(:zap_request_json) { valid_event.merge(fields).to_json.b.sub('marker') { replacement } }

        it 'rejects the request as invalid JSON' do
          expect(validator.valid?).to be(false)
          expect(validator.errors.first).to start_with('Invalid JSON:')
        end
      end
    end

    {
      'valid text' => 'original',
      'invalid UTF-8 bytes' => invalid_byte,
      'an unpaired Unicode surrogate' => '\uDC00'
    }.each do |description, replacement|
      context "with #{description} in an overwritten content value" do
        let(:zap_request_json) do
          valid_event.to_json.b.sub('"content":""') { %("content":"#{replacement}","content":"") }
        end

        it 'rejects the request as invalid JSON' do
          expect(validator.valid?).to be(false)
          expect(validator.errors.first).to start_with('Invalid JSON:')
        end
      end
    end

    [Encoding::UTF_8, Encoding::BINARY].each do |encoding|
      context "with an invalid byte in a comment in #{encoding} input" do
        let(:zap_request_json) { ("/*\xFF*/".b + valid_event.to_json).force_encoding(encoding).freeze }

        it 'rejects the request as invalid UTF-8' do
          expect(validator.valid?).to be(false)
          expect(validator.errors).to eq(['Invalid JSON: invalid UTF-8'])
          expect(validator.parsed_event).to be_nil
        end
      end
    end

    context 'with UTF-8 content in a binary string' do
      let(:zap_request_json) { recompute_id(valid_event.merge('content' => "Zap \u{26A1}")).to_json.b.freeze }

      it 'accepts the request and decodes its content' do
        expect(validator.valid?).to be(true)
        expect(validator.parsed_event['content']).to eq("Zap \u{26A1}")
      end
    end

    context 'with Unicode content encoded as UTF-16LE' do
      let(:zap_request_json) do
        event = valid_event.merge('content' => "Zap \u{26A1}")
        recompute_id(event).to_json.encode(Encoding::UTF_16LE)
      end

      it 'accepts the request and decodes its content' do
        expect(validator.valid?).to be(true)
        expect(validator.parsed_event['content']).to eq("Zap \u{26A1}")
      end
    end

    context 'with a non-string request' do
      let(:zap_request_json) { [valid_event] }

      it 'rejects the request with a type error message' do
        expect(validator.valid?).to be(false)
        expect(validator.errors).to eq(['Expected a JSON string, got Array'])
      end
    end

    {
      'a string' => 'x',
      'an integer' => 1,
      'an object' => {},
      'null' => nil
    }.each do |description, tags|
      context "when tags is #{description}" do
        let(:zap_request_json) { recompute_id(valid_event.merge('tags' => tags)).to_json }

        it 'rejects the request with a tag format error' do
          expect(validator.valid?).to be(false)
          expect(validator.errors).to eq(["Invalid 'tags': expected an array of arrays"])
        end
      end
    end

    context 'with a non-array tag alongside valid tags' do
      let(:zap_request_json) do
        event = valid_event.merge('tags' => valid_event['tags'] + [nil])
        recompute_id(event).to_json
      end

      it 'rejects the request with a tag format error' do
        expect(validator.valid?).to be(false)
        expect(validator.errors).to eq(["Invalid 'tags': expected an array of arrays"])
      end
    end

    context 'with missing required fields' do
      let(:zap_request_json) { { 'id' => 'abc' }.to_json }

      it 'returns false' do
        expect(validator.valid?).to be(false)
      end
    end

    {
      'a numeric string' => '1609459200',
      'a fractional number' => 1_609_459_200.5,
      'null' => nil,
      'an overflowing exponent' => JSON::Fragment.new('1e400')
    }.each do |description, created_at|
      context "when created_at is #{description}" do
        let(:zap_request_json) { valid_event.merge('created_at' => created_at).to_json }

        it 'rejects the request with a timestamp error' do
          expect(validator.valid?).to be(false)
          expect(validator.errors).to eq(["Invalid 'created_at': expected an integer timestamp"])
        end
      end
    end

    context 'with wrong kind' do
      let(:zap_request_json) { valid_event.merge('kind' => 1).to_json }

      it 'returns false' do
        expect(validator.valid?).to be(false)
      end

      it 'adds an error about invalid kind' do
        validator.valid?
        expect(validator.errors.first).to match(/Invalid kind/)
      end
    end

    context 'with non-integer kind' do
      let :zap_request_json do
        event = valid_event.merge('kind' => 9734.0)
        recompute_id(event).to_json
      end

      it 'returns false' do
        expect(validator.valid?).to be(false)
      end

      it 'adds an error about invalid kind' do
        validator.valid?
        expect(validator.errors.first).to match(/Invalid kind/)
      end
    end

    context 'without p tag' do
      let :zap_request_json do
        event = valid_event.dup
        event['tags'] = event['tags'].reject { |tag| tag[0] == 'p' }
        recompute_id(event).to_json
      end

      it 'returns false' do
        expect(validator.valid?).to be(false)
      end
    end

    context 'with malformed p tag value' do
      let :zap_request_json do
        event = valid_event.dup
        event['tags'] = event['tags'].reject { |tag| tag[0] == 'p' }
        event['tags'] << ['p', 'not-a-hex-pubkey']
        recompute_id(event).to_json
      end

      it 'returns false' do
        expect(validator.valid?).to be(false)
      end

      it 'adds an error about p tag format' do
        validator.valid?
        expect(validator.errors.first).to match(/Invalid 'p' tag/)
      end
    end

    context 'with non-string p tag value' do
      let :zap_request_json do
        event = valid_event.dup
        event['tags'] = event['tags'].reject { |tag| tag[0] == 'p' }
        event['tags'] << ['p', 123]
        recompute_id(event).to_json
      end

      it 'returns false' do
        expect(validator.valid?).to be(false)
      end

      it 'adds an error about missing p tag value' do
        validator.valid?
        expect(validator.errors.first).to match(/Missing required 'p' tag/)
      end
    end

    context 'without relays tag' do
      let :zap_request_json do
        event = valid_event.dup
        event['tags'] = event['tags'].reject { |tag| tag[0] == 'relays' }
        recompute_id(event).to_json
      end

      it 'returns false' do
        expect(validator.valid?).to be(false)
      end
    end

    context 'with any relay URL strings' do
      let(:zap_request_json) do
        event_with_relays([
          'wss://relay.example.com',
          'ws://localhost:4848',
          'http://not-a-websocket.example.com',
          'wss://192.168.1.1'
        ])
      end

      it 'accepts without validating URL format' do
        expect(validator.valid?).to be(true)
      end
    end

    context 'without an amount tag' do
      let(:zap_request_json) do
        tags = valid_event['tags'].reject { |tag| tag[0] == 'amount' }
        recompute_id(valid_event.merge('tags' => tags)).to_json
      end

      it 'accepts the request and returns no amount' do
        expect(validator.valid?).to be(true)
        expect(validator.amount_msats).to be_nil
      end
    end

    {
      'with an object-valued amount tag' => [['amount', {}]],
      'with a numeric amount tag' => [['amount', 21_000]],
      'with a null amount tag value' => [['amount', nil]],
      'with an amount tag missing its value' => [['amount']],
      'with an invalid amount tag after a valid one' => [%w[amount 21000], ['amount', {}]]
    }.each do |description, amount_tags|
      context description do
        let(:zap_request_json) do
          tags = valid_event['tags'].reject { |tag| tag[0] == 'amount' } + amount_tags
          recompute_id(valid_event.merge('tags' => tags)).to_json
        end

        it 'rejects the request with an amount tag error' do
          expect(validator.valid?).to be(false)
          expect(validator.errors).to eq(["Invalid 'amount' tag: expected a string value"])
        end
      end
    end

    describe 'string amount values' do
      let(:zap_request_json) do
        tags = valid_event['tags'].reject { |tag| tag[0] == 'amount' } + [['amount', amount]]
        recompute_id(valid_event.merge('tags' => tags)).to_json
      end

      ['', '12msat', '-1', '+1', '1.5', ' 12', "12\n", '1_000'].each do |value|
        context "with #{value.inspect}" do
          let(:amount) { value }

          it 'rejects the request and returns no amount' do
            expect(validator.valid?).to be(false)
            expect(validator.errors).to eq(["Invalid 'amount' tag: expected decimal digits"])
            expect(validator.amount_msats).to be_nil
          end
        end
      end

      { '0' => 0, '00012' => 12 }.each do |value, msats|
        context "with #{value.inspect}" do
          let(:amount) { value }

          it 'accepts the request and reads the amount in base ten' do
            expect(validator.valid?).to be(true)
            expect(validator.amount_msats).to eq(msats)
          end
        end
      end
    end

    context 'with invalid event ID' do
      let(:zap_request_json) { valid_event.merge('id' => 'a' * 64).to_json }

      it 'returns false' do
        expect(validator.valid?).to be(false)
      end
    end

    context 'with malformed field formats' do
      let(:zap_request_json) { valid_event.merge('id' => 'xyz!').to_json }

      it 'returns false' do
        expect(validator.valid?).to be(false)
      end
    end

    context 'with signature verification enabled' do
      let(:key_pair) { NostrZap::KeyPair.generate }

      let :signed_event do
        pubkey = key_pair.public_key_hex
        created_at = 1_609_459_200
        kind = 9734
        tags = [
          ['p', 'b' * 64],
          ['relays', 'wss://relay1.example.com'],
          ['amount', '21000']
        ]
        content = ''

        event_data = { pubkey: pubkey, created_at: created_at, kind: kind, tags: tags, content: content }
        event_id = NostrZap::Crypto.compute_event_id(**event_data)
        signature = key_pair.sign_event(event_data)

        {
          'id' => event_id,
          'pubkey' => pubkey,
          'created_at' => created_at,
          'kind' => kind,
          'tags' => tags,
          'content' => content,
          'sig' => signature
        }
      end

      context 'with a correctly signed event' do
        subject(:validator) { described_class.new(signed_event.to_json, verify_signatures: true) }

        it { is_expected.to be_valid }
      end

      context 'with a tampered signature' do
        subject(:validator) { described_class.new(tampered.to_json, verify_signatures: true) }

        let(:tampered) { signed_event.merge('sig' => 'a' * 128) }

        it 'returns false' do
          expect(validator.valid?).to be(false)
        end

        it 'adds an error about the signature' do
          validator.valid?
          expect(validator.errors.first).to match(/Invalid signature/)
        end
      end
    end
  end

  describe '#recipient_pubkey' do
    before { validator.valid? }

    it 'returns the pubkey from the p tag' do
      expect(validator.recipient_pubkey).to eq('b' * 64)
    end
  end

  describe '#relay_urls' do
    before { validator.valid? }

    it 'returns the relay URLs from the relays tag' do
      expect(validator.relay_urls).to eq(%w[wss://relay1.example.com wss://relay2.example.com])
    end
  end

  describe '#amount_msats' do
    before { validator.valid? }

    it 'returns the amount in millisatoshis' do
      expect(validator.amount_msats).to eq(21_000)
    end
  end

  describe '#zapped_event_id' do
    before { validator.valid? }

    context 'when e tag is present' do
      let :zap_request_json do
        event = valid_event.dup
        event['tags'] << %w[e event_id_being_zapped]
        recompute_id(event).to_json
      end

      it 'returns the event ID' do
        expect(validator.zapped_event_id).to eq('event_id_being_zapped')
      end
    end

    context 'when e tag is missing' do
      it 'returns nil' do
        expect(validator.zapped_event_id).to be_nil
      end
    end
  end

  def recompute_id(event)
    serialized = [0, event['pubkey'], event['created_at'], event['kind'], event['tags'], event['content']].to_json
    event['id'] = Digest::SHA256.hexdigest(serialized)
    event
  end

  def event_with_relays(relay_urls)
    event = valid_event.dup
    event['tags'] = event['tags'].reject { |tag| tag[0] == 'relays' }
    event['tags'] << ['relays', *relay_urls]
    recompute_id(event).to_json
  end
end
