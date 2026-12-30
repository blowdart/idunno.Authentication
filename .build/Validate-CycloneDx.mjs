// Strictly validates CycloneDX 1.6 JSON documents against the schema bundled in the official CycloneDX library.
// Usage: node .build/Validate-CycloneDx.mjs <bom.cdx.json> [...]
import { readFile } from 'node:fs/promises';
import { Spec, Validation } from '@cyclonedx/cyclonedx-library';

const files = process.argv.slice(2);
if (files.length === 0) {
  console.error('Usage: node Validate-CycloneDx.mjs <bom.cdx.json> [...]');
  process.exit(2);
}

const validator = new Validation.JsonStrictValidator(Spec.Version.v1dot6);
let failed = false;
for (const file of files) {
  const errors = await validator.validate(await readFile(file, 'utf8'));
  if (errors === null) {
    console.log(`${file}: valid CycloneDX 1.6`);
  } else {
    failed = true;
    console.error(`${file}: invalid CycloneDX 1.6`);
    console.error(JSON.stringify(errors, null, 2));
  }
}

process.exit(failed ? 1 : 0);
