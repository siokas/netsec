// Shell quoting for copying a command line, so the copied text pastes back
// into a shell as the same arguments.

public enum ShellQuote {
    /// Characters that are safe unquoted in a POSIX shell word.
    private static let safe = Set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:=,+@%")

    /// `arg` as one shell word: unchanged when it is plain, else in single
    /// quotes (an inner `'` becomes `'\''`).
    public static func quote(_ arg: String) -> String {
        if !arg.isEmpty, arg.allSatisfy({ safe.contains($0) }) { return arg }
        return "'" + arg.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    public static func join(_ args: [String]) -> String {
        args.map(quote).joined(separator: " ")
    }
}
