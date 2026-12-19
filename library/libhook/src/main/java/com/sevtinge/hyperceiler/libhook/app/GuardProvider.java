/*
 * This file is part of HyperCeiler.

 * HyperCeiler is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License.

 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.

 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.

 * Copyright (C) 2023-2026 HyperCeiler Contributions
 */
package com.sevtinge.hyperceiler.libhook.app;

import com.hchen.database.HookBase;
import com.sevtinge.hyperceiler.common.utils.PrefsBridge;
import com.sevtinge.hyperceiler.libhook.base.BaseLoad;
import com.sevtinge.hyperceiler.libhook.rules.guardprovider.DisableRiskAppData;
import com.sevtinge.hyperceiler.libhook.rules.guardprovider.DisableRootedCheck;
import com.sevtinge.hyperceiler.libhook.rules.guardprovider.DisableUploadAppListNew;
import com.sevtinge.hyperceiler.libhook.utils.hookapi.tool.HiddenApiCompat;

@HookBase(targetPackage = "com.miui.guardprovider")
public class GuardProvider extends BaseLoad {
    @Override
    public void onPackageLoaded() {
        // guardprovider 3.1.4 (Android 17) initialises a MethodHandles helper for
        // CancellationSignal.createTransport when its IVirusScanServer is bound. Without a
        // hidden API exemption that class initialiser throws ExceptionInInitializerError and
        // kills the binder thread, so exempt this process before any of its code runs.
        HiddenApiCompat.exemptAll("GuardProvider", "com.miui.guardprovider");
        initHook(new DisableRootedCheck(), PrefsBridge.getBoolean("guard_provider_disable_root_check"));
        initHook(new DisableUploadAppListNew(), PrefsBridge.getBoolean("disable_upload_applist"));
        // 风险应用名单在 OS4 搬到了 guardprovider，和安全中心侧 FuckRiskPkg 共用同一个开关
        initHook(new DisableRiskAppData(), PrefsBridge.getBoolean("security_center_disable_send_malicious_app_notification"));
    }
}
