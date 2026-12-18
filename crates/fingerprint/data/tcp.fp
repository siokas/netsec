# TCP signatures in p0f notation:
#   ver:ittl:olen:mss:wsize,scale:olayout:quirks:pclass
# `*` matches any value in a field. wsize is a number, `*` or `mss*N`.
# The first matching entry of a section wins, so exact entries come before
# broad ones. A label starting with `g:` is a broad match, shown as
# "probably ...".
#
# This is a small table kept by hand, not p0f's database. A stack that
# matches nothing is shown with its raw signature and no guess.
#
# [synack] layouts assume the SYN offered MSS, window scaling, SACK and
# timestamps, as the operating system's own connects (and a Devices scan) do.

[syn]

label = macOS, iOS or another Apple system
sig   = 4:64:0:*:65535,*:mss,nop,ws,nop,nop,ts,sok,eol+1:*:0

label = Linux 3.x or newer, or Android
sig   = 4:64:0:*:*,*:mss,sok,ts,nop,ws:*:0

label = Linux (TCP timestamps off)
sig   = 4:64:0:*:*,*:mss,nop,nop,sok,nop,ws:*:0

label = Windows 7 or newer
sig   = 4:128:0:*:*,*:mss,nop,ws,nop,nop,sok:*:0

label = Windows XP or Server 2003
sig   = 4:128:0:*:*,*:mss,nop,nop,sok:*:0

label = FreeBSD
sig   = 4:64:0:*:65535,*:mss,nop,ws,sok,ts:*:0

label = OpenBSD
sig   = 4:64:0:*:16384,*:mss,nop,nop,sok,nop,ws,nop,nop,ts:*:0

label = g:Windows
sig   = 4:128:0:*:*,*:*:*:*

[synack]

label = macOS, iOS or another Apple system
sig   = 4:64:0:*:65535,*:mss,nop,ws,nop,nop,ts,sok,eol+1:*:0

label = Linux 3.x or newer, or Android
sig   = 4:64:0:*:*,*:mss,sok,ts,nop,ws:*:0

label = Linux (TCP timestamps off)
sig   = 4:64:0:*:*,*:mss,nop,nop,sok,nop,ws:*:0

label = Windows 7 or newer
sig   = 4:128:0:*:*,*:mss,nop,ws,nop,nop,sok:*:0

label = FreeBSD
sig   = 4:64:0:*:65535,*:mss,nop,ws,sok,ts:*:0

label = Cisco IOS
sig   = 4:255:0:*:4128,*:mss:*:0

label = g:Windows
sig   = 4:128:0:*:*,*:*:*:*
