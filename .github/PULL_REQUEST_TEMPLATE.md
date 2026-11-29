## Summary

Describe the change and why it is needed.

## Related issue

Closes #

## Type of change

- [ ] Bug fix
- [ ] New passive source or signal
- [ ] Evidence or scoring change
- [ ] Dataset update
- [ ] TLS, JARM, or parser change
- [ ] CLI or report change
- [ ] Documentation
- [ ] Packaging or CI
- [ ] Refactor with no behavior change

## Testing

Describe the commands and evidence used to validate the change.

```bash
python -m pytest
python -m compileall -q origintrace
```

For source, dataset, or scoring changes, include the offline fixtures and the
before/after behavior.

## Documentation

- [ ] User-facing documentation is updated.
- [ ] `CHANGELOG.md` has an entry under `Unreleased`.
- [ ] `docs/EVIDENCE-MODEL.md` is updated for weight or threshold changes.
- [ ] New sources or datasets document their provenance and failure behavior.

## Safety and authorization

- [ ] The change does not weaken the non-routable guard, the scope reminder, or
      the default-off `--probe-rules` behavior.
- [ ] No secrets, credentials, private keys, customer data, or third-party scan
      results are included.
- [ ] Any network testing used authorised targets only.
- [ ] Security-sensitive changes were discussed privately when appropriate.

## Checklist

- [ ] The change is focused and does not include unrelated formatting or
      dependency updates.
- [ ] Tests cover the new behavior or the bug being fixed.
- [ ] The package builds and the wheel smoke test passes when packaging changes.
- [ ] The pull request links the relevant issue or discussion.
