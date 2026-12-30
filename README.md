# honest-pass-go-demo

Minimal zero-dependency Go token-bucket rate limiter used as the cross-repo portability proof for [shankywho/honest-pass](https://github.com/shankywho/honest-pass).

`.chainguard/honest-pass/`, `.chainguard/ci/integrity.*`, and `.chainguard/ci/escape-hatches.*` are copied verbatim with **zero edits** and **zero Go toolchain installed** inside the Chainguard Checks microVM.

## Usage

```go
tb := limiter.NewTokenBucket(3, 1)
allowed := tb.Allow("client-id", time.Now().Unix())
```
