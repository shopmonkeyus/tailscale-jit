# jitd's container image, built by the release workflow (.github/workflows/release.yml).
#
# It packages the release's own jitd-linux-amd64 rather than compiling again,
# so the image runs the same bytes as the release asset and its SHA256SUMS
# entry. That means it needs dist/ from the workflow's Build step:
#   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/jitd-linux-amd64 ./jitd
#   docker build --platform linux/amd64 .
#
# jitd is static (modernc.org/sqlite is pure Go), so distroless/static is
# enough: CA certificates and tzdata, no shell. The base is pinned by digest
# (the multi-arch index for :nonroot) so a rebuild of the same tag gets the
# same base.
FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

COPY --chmod=0555 dist/jitd-linux-amd64 /jitd

# distroless's nonroot user. Kubernetes may run it as another non-root UID;
# jitd only writes to its -state-dir, -data and TMPDIR.
USER 65532:65532
ENTRYPOINT ["/jitd"]
