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
package com.sevtinge.hyperceiler.libhook.utils.hookapi.tool;

import com.sevtinge.hyperceiler.common.log.XposedLog;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.lang.reflect.Method;

/**
 * Process-local hidden API exemption for ROMs/processes where LSPosed's hidden API bypass is not
 * in effect (for example HyperOS 4's guardprovider, which has no scoped module otherwise).
 *
 * <p>Uses {@code MethodHandles.Lookup.IMPL_LOOKUP} obtained through {@code sun.misc.Unsafe} to call
 * {@code VMRuntime.setHiddenApiExemptions(new String[]{"L"})}; no reflection on hidden members is
 * needed, so the bootstrap itself is not subject to hidden API enforcement.
 */
public final class HiddenApiCompat {
    private HiddenApiCompat() {}

    public static boolean exemptAll(String tag, String pkg) {
        try {
            Class<?> unsafeClass = Class.forName("sun.misc.Unsafe");
            Field theUnsafeField = unsafeClass.getDeclaredField("theUnsafe");
            theUnsafeField.setAccessible(true);
            Object unsafe = theUnsafeField.get(null);

            Method staticFieldBase = unsafeClass.getMethod("staticFieldBase", Field.class);
            Method staticFieldOffset = unsafeClass.getMethod("staticFieldOffset", Field.class);
            Method getObject = unsafeClass.getMethod("getObject", Object.class, long.class);

            Field implLookupField = MethodHandles.Lookup.class.getDeclaredField("IMPL_LOOKUP");
            Object base = staticFieldBase.invoke(unsafe, implLookupField);
            long offset = (Long) staticFieldOffset.invoke(unsafe, implLookupField);
            MethodHandles.Lookup implLookup = (MethodHandles.Lookup) getObject.invoke(unsafe, base, offset);

            Class<?> vmRuntime = Class.forName("dalvik.system.VMRuntime");
            MethodHandle getRuntime = implLookup.findStatic(
                vmRuntime, "getRuntime", MethodType.methodType(vmRuntime));
            Object runtime = getRuntime.invoke();
            MethodHandle setExemptions = implLookup.findVirtual(
                vmRuntime, "setHiddenApiExemptions", MethodType.methodType(void.class, String[].class));
            setExemptions.invoke(runtime, (Object) new String[]{"L"});
            return true;
        } catch (Throwable t) {
            XposedLog.w(tag, pkg, "HiddenApiCompat.exemptAll failed", t);
            return false;
        }
    }
}
