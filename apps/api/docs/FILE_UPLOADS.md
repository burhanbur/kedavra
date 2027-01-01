# Multipart form uploads

Use `internal/platform/storage.Local` as an injected service for an existing form handler. No separate upload endpoint, file table, or queue is required.

## Construction

Construct the service once at the application composition root, then pass it to the handler that needs it:

```go
photoStorage, err := storage.NewLocal(
    "./storage/profile-photos",
    2*1024*1024,
    []string{"image/jpeg", "image/png", "image/webp"},
)
if err != nil {
    return nil, err
}
// Pass photoStorage to your profile handler constructor.
```

The directory is private. Do not expose it using `app.Static`. Configure the directory using your application's typed configuration when wiring an actual feature. Ensure the deployment user owns it; use a persistent volume when deploying containers.

## Handler flow

1. Require authentication and the appropriate permission.
2. Read normal multipart fields with `c.FormValue`, populate an explicit DTO, and validate it normally. Validate fields before saving a file.
3. Read the optional photo using `c.FormFile("profile_photo")`. Distinguish a missing optional file from malformed multipart input. Return a safe bad-request error for malformed input.
4. Call `photoStorage.Save(c.UserContext(), header)`. Return its error to the existing global error handler.
5. Pass the returned `File.Key` to the business service to persist with the user. Never accept an arbitrary client storage key or filesystem path.
6. If the database operation fails, delete the newly saved file with `photoStorage.Delete`; log cleanup failures without replacing the original error. Use a separate bounded cleanup context if the request has been canceled.
7. After a successful photo replacement, delete the old key read from the authorized database record. Never delete the old file before the database update succeeds. Log a failure so cleanup can be retried.
8. Write responses through `internal/shared/response`.

`Save` accepts a `*multipart.FileHeader`, so it works directly with Fiber's `FormFile`. It returns `Key`, detected `ContentType`, and actual byte `Size`; no absolute filesystem path or public URL is returned.

## Limits and security

- Keep Fiber's `APP_BODY_LIMIT` slightly above the per-file limit to allow multipart fields and boundaries. It bounds the entire request; the storage service additionally bounds each copied file.
- For a single photo, accept only one file for that field. For multi-file forms, enforce the file count and aggregate size in the handler.
- Original filenames, extensions, and client MIME headers do not determine the stored name or type. MIME is sniffed from content; keys use UUIDv7 and a server-selected extension.
- Sniffing is not full image validation, antivirus scanning, or protection against decompression bombs. If processing images, impose decoded dimension/pixel limits. Do not allow HTML, SVG, or executable uploads by default.
- New directories use `0700`, files use `0600`. Existing directory permissions are not changed automatically.
- `Delete` accepts only supported service-generated key shapes, confines operations to the storage root, and is idempotent for missing files. Authorization is still the caller's responsibility.
- File storage and database commits are not one atomic transaction. Compensating deletion handles ordinary failures; crashes may still leave orphan files requiring occasional reconciliation.
- Private downloads need an authorized handler resolving the stored key from the database. Such an endpoint is not included here.

## Scope

This service is ready to inject into multipart form handlers. It does not add a profile-photo column, change existing user JSON endpoints, create public routes, or modify the API contract. Add a migration, DTO validation, wiring, tests, and OpenAPI multipart schema when implementing a concrete form.
