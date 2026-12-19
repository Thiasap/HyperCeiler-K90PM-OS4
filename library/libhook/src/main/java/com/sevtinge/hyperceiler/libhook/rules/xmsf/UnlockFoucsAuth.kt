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
package com.sevtinge.hyperceiler.libhook.rules.xmsf

import android.os.Bundle
import com.sevtinge.hyperceiler.common.log.XposedLog
import com.sevtinge.hyperceiler.libhook.base.BaseHook
import io.github.lingqiqi5211.ezhooktool.core.callMethod
import io.github.lingqiqi5211.ezhooktool.xposed.dsl.createBeforeHook
import java.lang.reflect.Field
import java.lang.reflect.Method
import java.lang.reflect.Modifier

object UnlockFoucsAuth : BaseHook() {
    private var getAuthError: Method? = null
    private var getAuthSuccess: Method? = null
    private var getErrorField: Field? = null
    private var authParamsField: Field? = null
    private var authCallbackField: Field? = null
    private var onAuthResult: Method? = null

    override fun useDexKit() = true

    override fun initDexKit(): Boolean {
        getAuthError = optionalMember("getAuthError") { dexKitBridge ->
            dexKitBridge.findClass {
                matcher {
                    className = "com.xiaomi.xms.auth.AuthSession"
                }
            }.findMethod {
                matcher {
                    modifiers = Modifier.FINAL
                    paramCount = 1
                    returnType = "android.os.Bundle"
                }
            }.singleOrNull()
        }
        // xmsf 7.5.x 及更早版本：AuthSession 有 0 参的 getAuthSuccess()。
        // 7.6.12 起该方法被移除，成功 Bundle 改在 AuthManager$binder$1.innerAuth 内联构造。
        getAuthSuccess = optionalMember("getAuthSuccess") { dexKitBridge ->
            dexKitBridge.findClass {
                matcher {
                    className = "com.xiaomi.xms.auth.AuthSession"
                }
            }.findMethod {
                matcher {
                    modifiers = Modifier.FINAL
                    paramCount = 0
                    returnType = "android.os.Bundle"
                }
            }.singleOrNull()
        }
        getErrorField = optionalMember("getErrorField") { dexKitBridge ->
            dexKitBridge.findClass {
                matcher {
                    className = "com.xiaomi.xms.auth.AuthError"
                }
            }.findField {
                matcher {
                    type = "int"
                }
            }.singleOrNull()
        }
        if (getAuthSuccess == null) {
            // xmsf 7.6.12+：需要自己构造成功 Bundle，取 AuthSession 的请求参数与回调字段。
            authParamsField = optionalMember("authParamsField") { dexKitBridge ->
                dexKitBridge.findClass {
                    matcher {
                        className = "com.xiaomi.xms.auth.AuthSession"
                    }
                }.findField {
                    matcher {
                        type = "android.os.Bundle"
                    }
                }.singleOrNull()
            }
            authCallbackField = optionalMember("authCallbackField") { dexKitBridge ->
                dexKitBridge.findClass {
                    matcher {
                        className = "com.xiaomi.xms.auth.AuthSession"
                    }
                }.findField {
                    matcher {
                        type = "com.xiaomi.xms.auth.IAuthServiceCallback"
                    }
                }.singleOrNull()
            }
        }
        if (getAuthError == null || getErrorField == null) {
            XposedLog.e(TAG, getPackageName(), "UnlockFoucsAuth: AuthSession error path not found")
            return false
        }
        if (getAuthSuccess == null && (authParamsField == null || authCallbackField == null)) {
            XposedLog.e(TAG, getPackageName(), "UnlockFoucsAuth: no supported auth success path")
            return false
        }
        return true
    }

    override fun init() {
        val errorMethod = getAuthError ?: return
        val errorField = getErrorField ?: return
        val successMethod = getAuthSuccess
        if (successMethod == null) {
            onAuthResult = findClassIfExists("com.xiaomi.xms.auth.IAuthServiceCallback")
                ?.getMethod("onAuthResult", Bundle::class.java)
        }
        errorMethod.createBeforeHook {
            val error = it.args[0] ?: return@createBeforeHook
            val errorCode = errorField.get(error)
            XposedLog.d(TAG, lpparam.packageName, "发现错误分发: $errorCode，正在拦截并强制返回成功")
            errorField.set(error, 0)
            if (successMethod != null) {
                it.result = it.thisObject.callMethod(successMethod.name)
                return@createBeforeHook
            }
            // xmsf 7.6.12：原来的 AuthSession.a(AuthError) 会构造错误 Bundle 并回调 onAuthResult。
            // 这里构造与 innerAuth 成功分支一致的 Bundle，再回调一次。
            val bundle = Bundle().apply {
                putInt("result_code", 0)
                putString("result_msg", "Auth is successful")
                (authParamsField?.get(it.thisObject) as? Bundle)?.let { params ->
                    putBundle("result_auth_params", params)
                }
            }
            val callback = authCallbackField?.get(it.thisObject)
            val callbackMethod = onAuthResult
            if (callback != null && callbackMethod != null) {
                try {
                    callbackMethod.invoke(callback, bundle)
                } catch (t: Throwable) {
                    XposedLog.w(TAG, lpparam.packageName, "UnlockFoucsAuth: auth callback failed", t)
                }
            }
            it.result = bundle
        }
    }
}
