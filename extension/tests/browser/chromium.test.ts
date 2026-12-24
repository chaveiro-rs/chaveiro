// SPDX-License-Identifier: GPL-3.0-or-later

import { startChromium } from "./chromium.ts";
import { testFilling } from "./scenarios.ts";

testFilling("Chromium", startChromium);
