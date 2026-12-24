// SPDX-License-Identifier: GPL-3.0-or-later

import { startFirefox } from "./firefox.ts";
import { testFilling } from "./scenarios.ts";

testFilling("Firefox", startFirefox);
