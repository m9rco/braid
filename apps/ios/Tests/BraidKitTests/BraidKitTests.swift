import BraidKit
import Foundation
import Testing

@Test func generateCryptoKitIdentity() {
    let id = BraidMobileIdentity.generate()
    #expect(id.ed25519PublicHex.count == 64)
    #expect(id.x25519PublicHex.count == 64)
}

@Test func parsePairingURI() throws {
    let sampleJSON = """
    {
      "issuer_node_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "issuer_name": "home-mac",
      "issuer_pubkey_hex": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "issuer_x25519_hex": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      "zone": "home",
      "endpoints": ["192.0.2.10:7421"],
      "relay_url": "wss://relay.example.com/ws",
      "default_trust_tier": "owner",
      "signature_hex": "dddd"
    }
    """
    let b64 = Data(sampleJSON.utf8)
        .base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
    let ticket = try BraidMobileIdentity.parsePairingURI("braid://pair/\(b64)")
    #expect(ticket.issuerName == "home-mac")
    #expect(ticket.zone == "home")
    #expect(ticket.relayUrl == "wss://relay.example.com/ws")
}
