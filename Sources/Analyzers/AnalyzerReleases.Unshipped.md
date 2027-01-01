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
