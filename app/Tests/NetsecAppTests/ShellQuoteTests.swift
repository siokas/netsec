import Testing
@testable import NetsecKit

@Suite struct ShellQuoteTests {
    @Test func plainArgsAreUnquoted() {
        #expect(ShellQuote.join(["curl", "-v", "https://example.com/a", "--max-time=5"]) == "curl -v https://example.com/a --max-time=5")
    }

    @Test func quotesSpacesAndMetacharacters() {
        #expect(ShellQuote.join(["curl", "-H", "Authorization: •••"]) == "curl -H 'Authorization: •••'")
        #expect(ShellQuote.join(["sh", "-c", "a && b | c > d"]) == "sh -c 'a && b | c > d'")
        #expect(ShellQuote.join(["echo", "$HOME", "*", "a;b"]) == "echo '$HOME' '*' 'a;b'")
    }

    @Test func escapesSingleQuotesAndEmpty() {
        #expect(ShellQuote.join(["echo", "it's"]) == "echo 'it'\\''s'")
        #expect(ShellQuote.join(["x", ""]) == "x ''")
    }
}
