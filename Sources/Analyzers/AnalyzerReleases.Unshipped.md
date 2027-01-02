; Unshipped analyzer release
; https://github.com/dotnet/roslyn-analyzers/blob/main/src/Microsoft.CodeAnalysis.Analyzers/ReleaseTrackingAnalyzers.Help.md

### New Rules

Rule ID | Category | Severity | Notes
--------|----------|----------|-------
HMD001 | Reliability | Warning | async void
HMD002 | Reliability | Warning | blocking on a task
HMD003 | Reliability | Warning | culture-sensitive interpolation
HMD004 | Reliability | Warning | new exception without its cause
HMD005 | Reliability | Warning | default is not null here
HMD006 | Security | Warning | secret bytes in an array that can move
HMD007 | Security | Warning | secret buffer without using
HMD008 | Security | Warning | SafeByteArray outside one method
HMD009 | Security | Warning | secret into an array that can move
HMD010 | Security | Warning | wiped buffer leaves its method
HMD011 | Security | Warning | copy of an exposed secret
HMD012 | Design | Warning | out parameter
HMD013 | Design | Warning | Try method that does not return bool
HMD014 | Design | Warning | null from a method whose return type is not nullable
HMD015 | Design | Warning | DebuggerDisplay without a private member
HMD016 | Design | Warning | exception of the platform
HMD017 | Design | Warning | exception text from outside its type
HMD018 | Design | Warning | more than one type in a file
HMD019 | Reliability | Warning | disposable without an owner
HMD020 | Reliability | Warning | disposed object leaves its method
HMD021 | Reliability | Warning | a type does not dispose what it makes
HMD022 | Reliability | Warning | a method disposes an object of its caller
