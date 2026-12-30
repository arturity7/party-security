// Loaded before the scripts in a test. Gives them another home folder, which the
// scripts themselves do not allow: the gate trusts what is in there.

import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';

os.userInfo = () => ({ homedir: process.env.PARTY_TEST_HOME });
syncBuiltinESMExports();
