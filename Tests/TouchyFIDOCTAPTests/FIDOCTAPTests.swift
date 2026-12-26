import CommonCrypto
import CryptoKit
import Foundation
import Testing
import TouchyCore
import TouchyFIDOCTAP

@Suite("TouchyFIDOCTAP")
struct FIDOCTAPTests {
    @Test("CBOR roundtrips all supported value types and boundary integers")
    func cborRoundtrip() throws {
        let values: [CBORValue] = [
            .unsignedInt(0),
            .unsignedInt(23),
            .unsignedInt(24),
            .unsignedInt(255),
            .unsignedInt(256),
            .unsignedInt(65_535),
            .unsignedInt(65_536),
            .unsignedInt(4_294_967_295),
            .unsignedInt(4_294_967_296),
            .unsignedInt(UInt64.max),
            .negativeInt(-1),
            .negativeInt(-24),
            .negativeInt(-25),
            .negativeInt(-256),
            .negativeInt(-257),
            .negativeInt(-65_536),
            .negativeInt(Int64.min),
            .byteString(Data()),
            .byteString(Data([0xDE, 0xAD, 0xBE, 0xEF])),
            .byteString(Data(repeating: 0xAA, count: 300)),
            .textString(""),
            .textString("FIDO_2_1"),
            .textString("YubiKey 🔑"),
            .bool(false),
            .bool(true),
            .null,
            .array([.unsignedInt(1), .negativeInt(-25), .textString("ok"), .bool(true), .null]),
            .map([
                (.unsignedInt(1), .textString("one")),
                (.unsignedInt(2), .array([.byteString(Data([1, 2, 3])), .bool(false), .null])),
            ]),
        ]

        for value in values {
            let encoded = CBORCodec.encode(value)
            let decoded = try CBORCodec.decode(encoded)
            #expect(decoded == value)
        }
    }

    @Test("CBOR canonical encoding enforces shortest integers and CTAP2 key ordering")
    func cborCanonicalEncoding() throws {
        #expect(CBORCodec.encode(.unsignedInt(0)) == Data([0x00]))
        #expect(CBORCodec.encode(.unsignedInt(23)) == Data([0x17]))
        #expect(CBORCodec.encode(.unsignedInt(24)) == Data([0x18, 0x18]))
        #expect(CBORCodec.encode(.unsignedInt(256)) == Data([0x19, 0x01, 0x00]))
        #expect(CBORCodec.encode(.negativeInt(-1)) == Data([0x20]))
        #expect(CBORCodec.encode(.negativeInt(-25)) == Data([0x38, 0x18]))
        #expect(CBORCodec.encode(.bool(false)) == Data([0xF4]))
        #expect(CBORCodec.encode(.bool(true)) == Data([0xF5]))

        let coseUnsorted: CBORValue = .map([
            (.negativeInt(-3), .byteString(Data([0x33]))),
            (.unsignedInt(3), .negativeInt(-25)),
            (.negativeInt(-1), .unsignedInt(1)),
            (.unsignedInt(1), .unsignedInt(2)),
            (.negativeInt(-2), .byteString(Data([0x22]))),
        ])
        let decodedCOSE = try CBORCodec.decode(CBORCodec.encode(coseUnsorted))
        let coseKeys: [CBORValue]? =
            if case .map(let entries) = decodedCOSE { entries.map(\.0) } else { nil }
        #expect(
            coseKeys == [
                .unsignedInt(1),
                .unsignedInt(3),
                .negativeInt(-1),
                .negativeInt(-2),
                .negativeInt(-3),
            ]
        )

        let stringKeysUnsorted: CBORValue = .map([
            (.textString("aa"), .unsignedInt(1)),
            (.textString("b"), .unsignedInt(2)),
            (.textString("a"), .unsignedInt(3)),
            (.textString("ab"), .unsignedInt(4)),
        ])
        let decodedStrings = try CBORCodec.decode(CBORCodec.encode(stringKeysUnsorted))
        let sortedStringKeys: [CBORValue]? =
            if case .map(let entries) = decodedStrings { entries.map(\.0) } else { nil }
        #expect(
            sortedStringKeys == [
                .textString("a"),
                .textString("b"),
                .textString("aa"),
                .textString("ab"),
            ]
        )
    }

    @Test("CBOR decoder rejects truncated, trailing, overflowing, and malformed inputs")
    func cborMalformedRejection() {
        #expect(throws: CBORError.emptyInput) {
            _ = try CBORCodec.decode(Data())
        }
        #expect(throws: CBORError.truncatedInput) {
            _ = try CBORCodec.decode(Data([0x18]))
        }
        #expect(throws: CBORError.truncatedInput) {
            _ = try CBORCodec.decode(Data([0x19, 0x01]))
        }
        #expect(throws: CBORError.truncatedInput) {
            _ = try CBORCodec.decode(Data([0x45, 0x01, 0x02]))
        }
        #expect(throws: CBORError.truncatedInput) {
            _ = try CBORCodec.decode(Data([0x9A, 0xFF, 0xFF, 0xFF, 0xFF]))
        }
        #expect(throws: CBORError.truncatedInput) {
            _ = try CBORCodec.decode(Data([0xBA, 0xFF, 0xFF, 0xFF, 0xFF]))
        }
        #expect(throws: CBORError.trailingBytes(1)) {
            _ = try CBORCodec.decode(Data([0x01, 0x02]))
        }
        #expect(throws: CBORError.invalidAdditionalInfo(31)) {
            _ = try CBORCodec.decode(Data([0x9F, 0xFF]))
        }
        #expect(throws: CBORError.invalidAdditionalInfo(28)) {
            _ = try CBORCodec.decode(Data([0x1C]))
        }
        #expect(throws: CBORError.invalidUTF8) {
            _ = try CBORCodec.decode(Data([0x62, 0xFF, 0xFE]))
        }
        #expect(throws: CBORError.integerOverflow) {
            _ = try CBORCodec.decode(Data([0x3B, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]))
        }
        #expect(throws: CBORError.unsupportedType(majorType: 7, additionalInfo: 23)) {
            _ = try CBORCodec.decode(Data([0xF7]))
        }

        let deeplyNested = Data(repeating: 0x81, count: 40) + Data([0x00])
        #expect(throws: CBORError.nestingDepthExceeded) {
            _ = try CBORCodec.decode(deeplyNested)
        }
    }

    @Test("CBOR decoder supports null and unwraps semantic tags cleanly")
    func cborNullAndSemanticTags() throws {
        #expect(CBORCodec.encode(.null) == Data([0xF6]))
        let decodedNull = try CBORCodec.decode(Data([0xF6]))
        #expect(decodedNull == .null)

        var tag0 = Data([0xC0])
        tag0.append(CBORCodec.encode(.textString("2026-01-01")))
        #expect(try CBORCodec.decode(tag0) == .textString("2026-01-01"))

        var tag24 = Data([0xD8, 0x18])
        tag24.append(CBORCodec.encode(.byteString(Data([0xAA, 0xBB]))))
        #expect(try CBORCodec.decode(tag24) == .byteString(Data([0xAA, 0xBB])))

        var tag258 = Data([0xD9, 0x01, 0x02])
        tag258.append(CBORCodec.encode(.array([.textString("FIDO_2_1"), .null])))
        #expect(try CBORCodec.decode(tag258) == .array([.textString("FIDO_2_1"), .null]))

        let deeplyTagged = Data(repeating: 0xC0, count: 40) + Data([0x00])
        #expect(throws: CBORError.nestingDepthExceeded) {
            _ = try CBORCodec.decode(deeplyTagged)
        }
    }

    @Test("CBOR decoder enforces cumulative node budget against nested amplification DoS")
    func cborNodeBudgetDoSRejection() throws {
        var valid500 = Data([0x99, 0x01, 0xF4])
        valid500.append(Data(repeating: 0x00, count: 500))
        let decoded500 = try CBORCodec.decode(valid500)
        #expect(decoded500.arrayValue?.count == 500)

        var flat4097 = Data([0x99, 0x10, 0x01])
        flat4097.append(Data(repeating: 0x00, count: 4_097))
        #expect(throws: CBORError.nodeLimitExceeded) {
            _ = try CBORCodec.decode(flat4097)
        }

        var nestedArrays = Data([0x94])
        for _ in 0..<20 {
            nestedArrays.append(contentsOf: [0x98, 210])
            nestedArrays.append(Data(repeating: 0x00, count: 210))
        }
        #expect(throws: CBORError.nodeLimitExceeded) {
            _ = try CBORCodec.decode(nestedArrays)
        }

        var nestedMaps = Data([0x94])
        for _ in 0..<20 {
            nestedMaps.append(contentsOf: [0xB8, 110])
            nestedMaps.append(Data(repeating: 0x00, count: 220))
        }
        #expect(throws: CBORError.nodeLimitExceeded) {
            _ = try CBORCodec.decode(nestedMaps)
        }
    }

    @Test("CTAPHID init response parsing validates nonce and allocated CID")
    func ctaphidInitParsing() throws {
        let nonce = Data([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
        let packets = try CTAPHIDFraming.packetize(
            channelID: CTAPHIDFraming.broadcastChannelID,
            command: .`init`,
            payload: nonce
        )
        #expect(packets.count == 1)
        #expect(packets[0].count == 64)
        #expect(packets[0][0..<4] == Data([0xFF, 0xFF, 0xFF, 0xFF]))
        #expect(packets[0][4] == (CTAPHIDCommand.`init`.rawValue | 0x80))
        #expect(packets[0][5] == 0x00)
        #expect(packets[0][6] == 0x08)
        #expect(packets[0][7..<15] == nonce)

        var responsePayload = nonce
        responsePayload.append(contentsOf: [0x01, 0x02, 0x03, 0x04])
        responsePayload.append(contentsOf: [0x02, 0x05, 0x04, 0x03, 0x05])

        let parsed = try CTAPHIDInitResponse.parse(responsePayload, expectedNonce: nonce)
        #expect(parsed.channelID == 0x0102_0304)

        var badNoncePayload = Data([0x00, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
        badNoncePayload.append(contentsOf: [0x01, 0x02, 0x03, 0x04, 0x02, 0x01, 0x00, 0x00, 0x04])
        #expect(throws: CTAPHIDFramingError.invalidInitResponse("Nonce mismatch.")) {
            _ = try CTAPHIDInitResponse.parse(badNoncePayload, expectedNonce: nonce)
        }

        var zeroCIDPayload = nonce
        zeroCIDPayload.append(contentsOf: [0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x04])
        #expect(throws: CTAPHIDFramingError.self) {
            _ = try CTAPHIDInitResponse.parse(zeroCIDPayload, expectedNonce: nonce)
        }
    }

    @Test("CTAPHID packetizes and reassembles multi-packet messages while skipping keepalives")
    func ctaphidMultiPacketAndKeepalive() throws {
        let cid: UInt32 = 0x1234_5678
        for length in [0, 1, 57, 58, 116, 117, 512] {
            let payload = Data((0..<length).map { UInt8($0 & 0xFF) })
            let packets = try CTAPHIDFraming.packetize(channelID: cid, command: .cbor, payload: payload)
            let expectedPacketCount = length <= 57 ? 1 : 1 + ((length - 57) + 58) / 59
            #expect(packets.count == expectedPacketCount)
            for packet in packets {
                #expect(packet.count == 64)
            }

            let keepalivePacket = try CTAPHIDFraming.packetize(
                channelID: cid,
                command: .keepalive,
                payload: Data([0x02])
            )[0]

            var reassembler = CTAPHIDReassembler(expectedChannelID: cid)
            let keepaliveEvent = try reassembler.ingest(keepalivePacket)
            #expect(keepaliveEvent == .keepalive(status: 0x02))

            var completed: CTAPHIDMessage?
            for (index, packet) in packets.enumerated() {
                let event = try reassembler.ingest(packet)
                if index < packets.count - 1 {
                    #expect(event == .incomplete)
                } else {
                    if case .complete(let message) = event {
                        completed = message
                    }
                }
            }
            #expect(completed == CTAPHIDMessage(channelID: cid, command: .cbor, payload: payload))
        }

        #expect(throws: CTAPHIDFramingError.payloadTooLarge(7_610)) {
            _ = try CTAPHIDFraming.packetize(
                channelID: cid,
                command: .cbor,
                payload: Data(repeating: 0x01, count: 7_610)
            )
        }
    }

    @Test("CTAPHID reassembler rejects wrong CID, out-of-order sequences, and bad packet sizes")
    func ctaphidReassemblerValidation() throws {
        let cid: UInt32 = 0x0A0B_0C0D
        let payload = Data(repeating: 0x42, count: 200)
        let packets = try CTAPHIDFraming.packetize(channelID: cid, command: .cbor, payload: payload)
        #expect(packets.count == 4)

        var wrongSizeReassembler = CTAPHIDReassembler(expectedChannelID: cid)
        #expect(throws: CTAPHIDFramingError.invalidPacketSize(10)) {
            _ = try wrongSizeReassembler.ingest(Data(repeating: 0, count: 10))
        }

        var wrongCIDReassembler = CTAPHIDReassembler(expectedChannelID: cid)
        let foreignPackets = try CTAPHIDFraming.packetize(channelID: 0xDEAD_BEEF, command: .cbor, payload: Data([0]))
        #expect(throws: CTAPHIDFramingError.unexpectedChannelID(expected: cid, actual: 0xDEAD_BEEF)) {
            _ = try wrongCIDReassembler.ingest(foreignPackets[0])
        }

        var unexpectedContReassembler = CTAPHIDReassembler(expectedChannelID: cid)
        #expect(throws: CTAPHIDFramingError.unexpectedContinuationPacket(sequence: 0)) {
            _ = try unexpectedContReassembler.ingest(packets[1])
        }

        var outOfOrderReassembler = CTAPHIDReassembler(expectedChannelID: cid)
        #expect(try outOfOrderReassembler.ingest(packets[0]) == .incomplete)
        #expect(throws: CTAPHIDFramingError.outOfOrderSequence(expected: 0, actual: 1)) {
            _ = try outOfOrderReassembler.ingest(packets[2])
        }
    }

    @Test("CTAPHID packetizes and reassembles CTAPHID_LOCK commands")
    func ctaphidLockPacketization() throws {
        let cid: UInt32 = 0x1122_3344
        let lockPackets = try CTAPHIDFraming.packetize(channelID: cid, command: .lock, payload: Data([3]))
        #expect(lockPackets.count == 1)
        #expect(lockPackets[0].count == 64)
        #expect(lockPackets[0][0..<4] == Data([0x11, 0x22, 0x33, 0x44]))
        #expect(lockPackets[0][4] == (CTAPHIDCommand.lock.rawValue | 0x80))
        #expect(lockPackets[0][4] == 0x84)
        #expect(lockPackets[0][5] == 0x00)
        #expect(lockPackets[0][6] == 0x01)
        #expect(lockPackets[0][7] == 0x03)

        var reassembler = CTAPHIDReassembler(expectedChannelID: cid)
        let lockEvent = try reassembler.ingest(lockPackets[0])
        #expect(lockEvent == .complete(CTAPHIDMessage(channelID: cid, command: .lock, payload: Data([3]))))

        let unlockPackets = try CTAPHIDFraming.packetize(channelID: cid, command: .lock, payload: Data([0]))
        #expect(unlockPackets.count == 1)
        #expect(unlockPackets[0][4] == 0x84)
        #expect(unlockPackets[0][7] == 0x00)
        let unlockEvent = try reassembler.ingest(unlockPackets[0])
        #expect(unlockEvent == .complete(CTAPHIDMessage(channelID: cid, command: .lock, payload: Data([0]))))
    }

    @Test("CTAP2Client verifies PIN with Protocol 2 (ECDH + HKDF-SHA256 + AES-256-CBC + subcommand 0x09)")
    func ctap2Protocol2Verification() throws {
        let authenticator = MockCTAP2Authenticator(
            expectedPin: "246810",
            protocols: [2, 1],
            retriesRemaining: 8,
            supportsPermissionsSubcommand: true
        )
        let client = CTAP2Client(transport: authenticator)

        let info = try client.getInfo()
        #expect(info.aaguidHex == "00112233445566778899aabbccddeeff")
        #expect(info.clientPinSet == true)
        #expect(info.pinUvAuthProtocols == [2, 1])
        #expect(info.minPinLength == 6)

        let correctPin = SecretBytes(utf8: "246810")
        let result = client.verifyPin(correctPin)
        #expect(result == .verified)
        #expect(authenticator.lastProtocolUsed == 2)
        #expect(authenticator.lastVerifySubcommand == 0x09)
        #expect(authenticator.lastRPID == "ssh:")
        #expect(authenticator.pinVerificationAttempts == 1)
        #expect(authenticator.lockChannelSeconds == [3])
        #expect(authenticator.unlockChannelCalls == 1)
    }

    @Test("CTAP2Client rejects PIN lengths outside minPinLength...63 without burning hardware retries")
    func ctap2PinLengthValidation() {
        let authenticator = MockCTAP2Authenticator(
            expectedPin: "246810",
            protocols: [2, 1],
            retriesRemaining: 8,
            supportsPermissionsSubcommand: true
        )
        let client = CTAP2Client(transport: authenticator)

        let tooShort = SecretBytes(utf8: "12345")
        #expect(client.verifyPin(tooShort) == .invalidPinLength(min: 6, max: 63))
        #expect(authenticator.pinVerificationAttempts == 0)
        #expect(authenticator.retriesRemaining == 8)
        #expect(authenticator.lockChannelSeconds.isEmpty)

        let tooLong = SecretBytes(utf8: String(repeating: "a", count: 64))
        #expect(client.verifyPin(tooLong) == .invalidPinLength(min: 6, max: 63))
        #expect(authenticator.pinVerificationAttempts == 0)
        #expect(authenticator.retriesRemaining == 8)
        #expect(authenticator.lockChannelSeconds.isEmpty)

        let maxValidPinString = String(repeating: "z", count: 63)
        let maxLenAuth = MockCTAP2Authenticator(
            expectedPin: maxValidPinString,
            protocols: [2],
            retriesRemaining: 8
        )
        let maxValidPin = SecretBytes(utf8: maxValidPinString)
        #expect(CTAP2Client(transport: maxLenAuth).verifyPin(maxValidPin) == .verified)
        #expect(maxLenAuth.pinVerificationAttempts == 1)

        // CTAP 2.1 §6.5.1: minPinLength counts Unicode code points, while max length (63) counts UTF-8 bytes.
        let tooFewCodePoints = SecretBytes(utf8: "🔑🔑🔑")
        #expect(client.verifyPin(tooFewCodePoints) == .invalidPinLength(min: 6, max: 63))
        #expect(authenticator.pinVerificationAttempts == 0)

        let sixMultibyteCodePoints = "éééééé"
        let utf8Auth = MockCTAP2Authenticator(
            expectedPin: sixMultibyteCodePoints,
            protocols: [2],
            retriesRemaining: 8
        )
        #expect(CTAP2Client(transport: utf8Auth).verifyPin(SecretBytes(utf8: sixMultibyteCodePoints)) == .verified)
        #expect(utf8Auth.pinVerificationAttempts == 1)

        let tooManyUTF8Bytes = SecretBytes(utf8: String(repeating: "🔑", count: 16))
        #expect(client.verifyPin(tooManyUTF8Bytes) == .invalidPinLength(min: 6, max: 63))
        #expect(authenticator.pinVerificationAttempts == 0)
    }

    @Test("CTAP2Client Protocol 2 falls back from subcommand 0x09 to 0x05 when unsupported")
    func ctap2Protocol2FallbackToSubcommand05() {
        let authenticator = MockCTAP2Authenticator(
            expectedPin: "987654",
            protocols: [2],
            retriesRemaining: 8,
            supportsPermissionsSubcommand: false,
            rotateKeyAgreementOnUnsupportedSubcommand: true
        )
        let client = CTAP2Client(transport: authenticator)

        let pin = SecretBytes(utf8: "987654")
        let result = client.verifyPin(pin)
        #expect(result == .verified)
        #expect(authenticator.lastProtocolUsed == 2)
        #expect(authenticator.lastVerifySubcommand == 0x05)
        #expect(authenticator.pinVerificationAttempts == 1)
    }

    @Test("CTAP2Client Protocol 2 falls back from 0x09 to 0x05 on 0x14, 0x2C, and 0x40")
    func ctap2Protocol2FallbackOnStrictStatusCodes() {
        let fallbackStatuses: [UInt8] = [
            CTAP2Status.missingParameter.rawValue,
            CTAP2Status.invalidOption.rawValue,
            CTAP2Status.unauthorizedPermission.rawValue,
        ]
        #expect(fallbackStatuses == [0x14, 0x2C, 0x40])

        for status in fallbackStatuses {
            let authenticator = MockCTAP2Authenticator(
                expectedPin: "987654",
                protocols: [2],
                retriesRemaining: 8,
                supportsPermissionsSubcommand: false,
                unsupportedPermissionsStatus: status
            )
            let client = CTAP2Client(transport: authenticator)

            let pin = SecretBytes(utf8: "987654")
            let result = client.verifyPin(pin)
            #expect(result == .verified)
            #expect(authenticator.lastProtocolUsed == 2)
            #expect(authenticator.lastVerifySubcommand == 0x05)
            #expect(authenticator.pinVerificationAttempts == 1)
        }
    }

    @Test("CTAP2Client verifies PIN with Protocol 1 (ECDH + SHA256 + zero IV + AES-256-CBC + subcommand 0x05)")
    func ctap2Protocol1Verification() {
        let authenticator = MockCTAP2Authenticator(
            expectedPin: "135790",
            protocols: [1],
            retriesRemaining: 8,
            supportsPermissionsSubcommand: false
        )
        let client = CTAP2Client(transport: authenticator)

        let pin = SecretBytes(utf8: "135790")
        let result = client.verifyPin(pin)
        #expect(result == .verified)
        #expect(authenticator.lastProtocolUsed == 1)
        #expect(authenticator.lastVerifySubcommand == 0x05)
        #expect(authenticator.pinVerificationAttempts == 1)
    }

    @Test("CTAP2Client re-queries remaining retries after wrong PIN")
    func ctap2WrongPinFetchesRemainingRetries() {
        let authenticator = MockCTAP2Authenticator(
            expectedPin: "correct-pin",
            protocols: [2, 1],
            retriesRemaining: 8
        )
        let client = CTAP2Client(transport: authenticator)

        let wrongPin = SecretBytes(utf8: "wrong-pin")
        let result = client.verifyPin(wrongPin)
        #expect(result == .invalidPin(retriesRemaining: 7))
        #expect(authenticator.retriesRemaining == 7)
    }

    @Test("CTAP2Client submits PIN verification when 1 retry remains")
    func ctap2LastRetryVerifies() {
        let authenticator = MockCTAP2Authenticator(
            expectedPin: "last-chance",
            protocols: [2, 1],
            retriesRemaining: 1
        )
        let client = CTAP2Client(transport: authenticator)

        let pin = SecretBytes(utf8: "last-chance")
        let result = client.verifyPin(pin)
        #expect(result == .verified)
        #expect(authenticator.pinVerificationAttempts == 1)
    }

    @Test("CTAP2Client maps pinAuthBlocked, pinBlocked, and pinNotSet accurately")
    func ctap2ErrorStatuses() {
        let pin = SecretBytes(utf8: "123456")

        let authBlockedAuth = MockCTAP2Authenticator(
            expectedPin: "123456",
            protocols: [2],
            retriesRemaining: 5,
            forcedVerifyStatus: CTAP2Status.pinAuthBlocked.rawValue
        )
        #expect(CTAP2Client(transport: authBlockedAuth).verifyPin(pin) == .pinAuthBlocked)

        let blockedAuth = MockCTAP2Authenticator(
            expectedPin: "123456",
            protocols: [2],
            retriesRemaining: 0
        )
        #expect(CTAP2Client(transport: blockedAuth).verifyPin(pin) == .pinBlocked)
        #expect(blockedAuth.pinVerificationAttempts == 0)

        let blockedOnSubmitAuth = MockCTAP2Authenticator(
            expectedPin: "123456",
            protocols: [2],
            retriesRemaining: 2,
            forcedVerifyStatus: CTAP2Status.pinBlocked.rawValue
        )
        #expect(CTAP2Client(transport: blockedOnSubmitAuth).verifyPin(pin) == .pinBlocked)

        let notSetInfoAuth = MockCTAP2Authenticator(
            expectedPin: "123456",
            protocols: [2],
            clientPinSet: false,
            retriesRemaining: 8
        )
        #expect(CTAP2Client(transport: notSetInfoAuth).verifyPin(pin) == .pinNotSet)
        #expect(notSetInfoAuth.pinVerificationAttempts == 0)

        let notSetStatusAuth = MockCTAP2Authenticator(
            expectedPin: "123456",
            protocols: [2],
            retriesRemaining: 8,
            forcedVerifyStatus: CTAP2Status.pinNotSet.rawValue
        )
        #expect(CTAP2Client(transport: notSetStatusAuth).verifyPin(pin) == .pinNotSet)
    }

    @Test("CTAP2Client surfaces transport failures cleanly for soft-fail handling")
    func ctap2TransportErrorSoftFail() {
        struct FailingTransport: CTAPTransport {
            func sendCTAP2Command(_ command: UInt8, cborPayload: Data) throws -> (status: UInt8, payload: Data) {
                throw FIDOHIDTransportError.timeout
            }
        }

        let client = CTAP2Client(transport: FailingTransport())
        let result = client.verifyPin(SecretBytes(utf8: "123456"))
        if case .transportError(let detail) = result {
            #expect(!detail.isEmpty)
        } else {
            Issue.record("Expected .transportError, got \(result)")
        }
    }

    @Test("FIDODeviceInfo resolves displayName using alias precedence and fallbacks")
    func fidoDeviceInfoDisplayName() {
        let device = FIDODeviceInfo(
            id: "1050:0407:12345678",
            productName: "YubiKey 5C Nano",
            manufacturer: "Yubico",
            vendorID: 0x1050,
            productID: 0x0407,
            locationID: 0x1420_0000,
            aaguidHex: "2fc0579f811347eab116bb5a8db9202a",
            supportsClientPin: true,
            ctap2Probed: true,
            retriesRemaining: 8
        )
        #expect(device.ctap2Probed)

        #expect(device.displayName(aliases: [:]) == "YubiKey 5C Nano")
        #expect(
            device.displayName(aliases: [
                "1050:0407:12345678": "Work Key",
                "2fc0579f811347eab116bb5a8db9202a": "AAGUID Alias",
                "1050:0407": "Generic YubiKey",
            ]) == "Work Key"
        )
        #expect(
            device.displayName(aliases: [
                "1050:0407:12345678": "   ",
                "2fc0579f811347eab116bb5a8db9202a": "AAGUID Alias",
                "1050:0407": "Generic YubiKey",
            ]) == "AAGUID Alias"
        )
        #expect(
            device.displayName(aliases: [
                "1050:0407": "Generic YubiKey"
            ]) == "Generic YubiKey"
        )

        let unnamed = FIDODeviceInfo(
            id: "1050:0407:loc-14200000",
            productName: "",
            manufacturer: "Yubico",
            vendorID: 0x1050,
            productID: 0x0407,
            locationID: 0x1420_0000
        )
        #expect(unnamed.displayName(aliases: [:]) == "Yubico")

        let bare = FIDODeviceInfo(
            id: "1050:0407",
            productName: "  ",
            manufacturer: nil,
            vendorID: 0x1050,
            productID: 0x0407
        )
        #expect(!bare.ctap2Probed)
        #expect(bare.displayName(aliases: [:]) == "FIDO2 Key (1050:0407)")

        #expect(
            FIDODeviceInfo.makeDeviceID(vendorID: 0x1050, productID: 0x0407, serialNumber: "1111", locationID: 99)
                == "1050:0407:1111"
        )
        #expect(
            FIDODeviceInfo.makeDeviceID(vendorID: 0x1050, productID: 0x0407, serialNumber: nil, locationID: 0x1420_0000)
                == "1050:0407:loc-14200000"
        )
        #expect(
            FIDODeviceInfo.makeDeviceID(vendorID: 0x1050, productID: 0x0407, serialNumber: "", locationID: 0)
                == "1050:0407"
        )
    }
}

private final class MockCTAP2Authenticator: CTAPTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var keyAgreementPrivateKey = P256.KeyAgreement.PrivateKey()
    private let expectedPinHashPrefix: Data
    private let protocols: [UInt8]
    private let clientPinSet: Bool?
    private let supportsPermissionsSubcommand: Bool
    private let unsupportedPermissionsStatus: UInt8
    private let rotateKeyAgreementOnUnsupportedSubcommand: Bool
    private let forcedVerifyStatus: UInt8?

    var retriesRemaining: Int
    var pinVerificationAttempts = 0
    var lastProtocolUsed: UInt8?
    var lastVerifySubcommand: UInt64?
    var lastRPID: String?
    var lockChannelSeconds: [UInt8] = []
    var unlockChannelCalls = 0

    init(
        expectedPin: String,
        protocols: [UInt8],
        clientPinSet: Bool? = true,
        retriesRemaining: Int = 8,
        supportsPermissionsSubcommand: Bool = true,
        unsupportedPermissionsStatus: UInt8 = CTAP2Status.invalidSubcommand.rawValue,
        rotateKeyAgreementOnUnsupportedSubcommand: Bool = false,
        forcedVerifyStatus: UInt8? = nil
    ) {
        self.expectedPinHashPrefix = Data(SHA256.hash(data: Data(expectedPin.utf8)).prefix(16))
        self.protocols = protocols
        self.clientPinSet = clientPinSet
        self.retriesRemaining = retriesRemaining
        self.supportsPermissionsSubcommand = supportsPermissionsSubcommand
        self.unsupportedPermissionsStatus = unsupportedPermissionsStatus
        self.rotateKeyAgreementOnUnsupportedSubcommand = rotateKeyAgreementOnUnsupportedSubcommand
        self.forcedVerifyStatus = forcedVerifyStatus
    }

    func lockChannel(seconds: UInt8) throws {
        lock.lock()
        defer { lock.unlock() }
        lockChannelSeconds.append(seconds)
    }

    func unlockChannel() {
        lock.lock()
        defer { lock.unlock() }
        unlockChannelCalls += 1
    }

    func sendCTAP2Command(_ command: UInt8, cborPayload: Data) throws -> (status: UInt8, payload: Data) {
        lock.lock()
        defer { lock.unlock() }

        switch command {
        case 0x04:
            return handleGetInfo()
        case 0x06:
            return try handleClientPIN(cborPayload)
        default:
            return (CTAP2Status.invalidCommand.rawValue, Data())
        }
    }

    private func handleGetInfo() -> (status: UInt8, payload: Data) {
        let aaguid = Data([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        ])
        var options: [(CBORValue, CBORValue)] = []
        if let clientPinSet {
            options.append((.textString("clientPin"), .bool(clientPinSet)))
        }
        let payload = CBORCodec.encode(
            .map([
                (.unsignedInt(0x01), .array([.textString("FIDO_2_0"), .textString("FIDO_2_1")])),
                (.unsignedInt(0x03), .byteString(aaguid)),
                (.unsignedInt(0x04), .map(options)),
                (.unsignedInt(0x06), .array(protocols.map { .unsignedInt(UInt64($0)) })),
                (.unsignedInt(0x0D), .unsignedInt(6)),
            ])
        )
        return (CTAP2Status.ok.rawValue, payload)
    }

    private func handleClientPIN(_ cborPayload: Data) throws -> (status: UInt8, payload: Data) {
        let request = try CBORCodec.decode(cborPayload)
        guard let rawProtocol = request.mapLookup(.unsignedInt(0x01))?.uintValue,
            let subCommand = request.mapLookup(.unsignedInt(0x02))?.uintValue
        else {
            return (CTAP2Status.invalidParameter.rawValue, Data())
        }
        let pinProtocol = UInt8(rawProtocol)
        guard protocols.contains(pinProtocol) else {
            return (CTAP2Status.invalidParameter.rawValue, Data())
        }

        switch subCommand {
        case 0x01:
            let payload = CBORCodec.encode(.map([(.unsignedInt(0x03), .unsignedInt(UInt64(retriesRemaining)))]))
            return (CTAP2Status.ok.rawValue, payload)

        case 0x02:
            let raw = keyAgreementPrivateKey.publicKey.rawRepresentation
            let coseKey: CBORValue = .map([
                (.unsignedInt(1), .unsignedInt(2)),
                (.unsignedInt(3), .negativeInt(-25)),
                (.negativeInt(-1), .unsignedInt(1)),
                (.negativeInt(-2), .byteString(Data(raw.prefix(32)))),
                (.negativeInt(-3), .byteString(Data(raw.suffix(32)))),
            ])
            let payload = CBORCodec.encode(.map([(.unsignedInt(0x01), coseKey)]))
            return (CTAP2Status.ok.rawValue, payload)

        case 0x09:
            guard supportsPermissionsSubcommand else {
                if rotateKeyAgreementOnUnsupportedSubcommand {
                    keyAgreementPrivateKey = P256.KeyAgreement.PrivateKey()
                }
                return (unsupportedPermissionsStatus, Data())
            }
            guard request.mapLookup(.unsignedInt(0x09))?.uintValue == 0x02 else {
                return (CTAP2Status.invalidParameter.rawValue, Data())
            }
            guard let rpId = request.mapLookup(.unsignedInt(0x0A))?.textStringValue, !rpId.isEmpty else {
                return (CTAP2Status.missingParameter.rawValue, Data())
            }
            lastRPID = rpId
            return try verifyPinRequest(request, pinProtocol: pinProtocol, subCommand: 0x09)

        case 0x05:
            return try verifyPinRequest(request, pinProtocol: pinProtocol, subCommand: 0x05)

        default:
            return (CTAP2Status.invalidSubcommand.rawValue, Data())
        }
    }

    private func verifyPinRequest(
        _ request: CBORValue,
        pinProtocol: UInt8,
        subCommand: UInt64
    ) throws -> (status: UInt8, payload: Data) {
        pinVerificationAttempts += 1
        lastProtocolUsed = pinProtocol
        lastVerifySubcommand = subCommand

        if let forcedVerifyStatus {
            return (forcedVerifyStatus, Data())
        }

        guard let platformCOSE = request.mapLookup(.unsignedInt(0x03)),
            let x = platformCOSE.mapLookup(.negativeInt(-2))?.byteStringValue,
            let y = platformCOSE.mapLookup(.negativeInt(-3))?.byteStringValue,
            x.count == 32,
            y.count == 32,
            let pinHashEnc = request.mapLookup(.unsignedInt(0x06))?.byteStringValue
        else {
            return (CTAP2Status.invalidParameter.rawValue, Data())
        }

        let platformPublicKey = try P256.KeyAgreement.PublicKey(rawRepresentation: x + y)
        let sharedSecret = try keyAgreementPrivateKey.sharedSecretFromKeyAgreement(with: platformPublicKey)

        let decryptedPinHashPrefix: Data
        if pinProtocol == 2 {
            guard pinHashEnc.count == 32 else {
                return (CTAP2Status.invalidParameter.rawValue, Data())
            }
            let aesKey = sharedSecret.hkdfDerivedSymmetricKey(
                using: SHA256.self,
                salt: Data(repeating: 0, count: 32),
                sharedInfo: Data("CTAP2 AES key".utf8),
                outputByteCount: 32
            ).withUnsafeBytes { Data($0) }
            let iv = Data(pinHashEnc.prefix(16))
            let ciphertext = Data(pinHashEnc.suffix(16))
            decryptedPinHashPrefix = try aes256CBCDecrypt(key: aesKey, iv: iv, ciphertext: ciphertext)
        } else {
            guard pinHashEnc.count == 16 else {
                return (CTAP2Status.invalidParameter.rawValue, Data())
            }
            let rawZ = sharedSecret.withUnsafeBytes { Data($0) }
            let aesKey = Data(SHA256.hash(data: rawZ))
            let zeroIV = Data(repeating: 0, count: 16)
            decryptedPinHashPrefix = try aes256CBCDecrypt(key: aesKey, iv: zeroIV, ciphertext: pinHashEnc)
        }

        if decryptedPinHashPrefix == expectedPinHashPrefix {
            retriesRemaining = 8
            let token = Data(repeating: 0xAB, count: 32)
            let payload = CBORCodec.encode(.map([(.unsignedInt(0x02), .byteString(token))]))
            return (CTAP2Status.ok.rawValue, payload)
        }

        retriesRemaining = max(0, retriesRemaining - 1)
        if retriesRemaining == 0 {
            return (CTAP2Status.pinBlocked.rawValue, Data())
        }
        return (CTAP2Status.pinInvalid.rawValue, Data())
    }

    private func aes256CBCDecrypt(key: Data, iv: Data, ciphertext: Data) throws -> Data {
        var output = [UInt8](repeating: 0, count: ciphertext.count)
        var outLength = 0
        let status: CCCryptorStatus = key.withUnsafeBytes { keyRaw in
            iv.withUnsafeBytes { ivRaw in
                ciphertext.withUnsafeBytes { ctRaw in
                    output.withUnsafeMutableBytes { outRaw in
                        CCCrypt(
                            CCOperation(kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(0),
                            keyRaw.baseAddress,
                            keyRaw.count,
                            ivRaw.baseAddress,
                            ctRaw.baseAddress,
                            ctRaw.count,
                            outRaw.baseAddress,
                            outRaw.count,
                            &outLength
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess, outLength == ciphertext.count else {
            throw CTAP2Error.cryptoError("Mock decrypt failed (\(status)).")
        }
        return Data(output)
    }
}
