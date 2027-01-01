#pragma once

namespace Config {

// Restores the persisted CheatConfig from NSUserDefaults (no-op when nothing
// was saved). Fields absent from the stored blob keep their compiled defaults,
// so default-OFF feature flags can never be switched ON by a load.
void LoadPersisted();

// Writes the current CheatConfig to NSUserDefaults under a single scrambled key.
void SavePersisted();

} // namespace Config
