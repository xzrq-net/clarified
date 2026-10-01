---
tier: nit
---
# Cache status says 'unavailable (io error)' when /var/cache is missing

Root refuses to create /var/cache (by design); the status line then reads 'cache unavailable (io error)' while the warning line explains '/var/cache: No such file or directory'. Name the actual reason in the status line (e.g. 'unavailable: /var/cache missing').

Closed: Status line points at the warning for generic I/O errors.
