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
package com.sevtinge.hyperceiler.libhook.rules.packageinstaller

import android.content.Context

import com.sevtinge.hyperceiler.common.log.XposedLog
import com.sevtinge.hyperceiler.libhook.base.BaseHook
import io.github.lingqiqi5211.ezhooktool.xposed.dsl.createHook
import java.lang.reflect.Method

object DisableCloudCheck : BaseHook() {

    override fun useDexKit() = true

    override fun initDexKit(): Boolean {
        // 改动日志 (2026.12.06)：
        // 旧锚点逐条离线复算（packageinstaller 5.5.9.0.0-20261119 dump）：
        //   1) NoNetworkInstallBtn（usingStrings("install_btn") + usingNumbers(16)）1 命中，
        //      但命中的是安装准备页的 UI 刷新方法 w5.d0.y2(Lt5/s;)V，不是无网络安装按钮；
        //   2) NormalInstallBtn 的特征串 "getString(if (shouldUseU…e R.string.start_install)"
        //      是反编译源码被折叠后的显示文本（含省略号），全包 0 命中，.single() 抛
        //      NoResultException，整个 initDexKit() 失败，连云控取数拦截也一起被跳过
        //      （日志：No result found for query）；自 6fc71905d 引入起这段就从未生效；
        //   3) DisableCloudCheck_Fetch 旧 paramTypes 用空串占位第 2 参、并要求第 6 参是
        //      kotlin.coroutines.Continuation；本 ROM 的 R8 把续体重命名成 La8/f;，0 命中。
        // 本版取数实现拆成 e.c（5 参包装，new 空 HashMap 后转发）+ e.d（6 参真正取数），
        // 新锚点改为结构不变量：6 参 + 返回 Object + 方法体构造 CloudResult$Success(CloudParams)，
        // 在本 ROM dump 上恰好 1 命中（e.d）。二次确认弹窗那段 UI 补充同时删除。
        // 复算细节见 .tmp/dexlab/pi-DisableCloudCheck.md。
        fetchMethods
        return true
    }

    /**
     * 云控取数（suspend）方法。
     * 本 ROM 签名：com.miui.packageInstaller.e.d(Context, CallingPackage, int, ApkInfo, HashMap, Continuation)Object
     * 成功路径构造 CloudResult$Success(CloudParams)；e.c 只是它的 5 参包装，一并覆盖。
     */
    private val fetchMethods by lazy<List<Method>> {
        // 本机 K90 Pro Max / OS4.0.8 的安装器是 5.5.5.0.0-20260821：先用本 fork 在该版本上
        // 实测命中的参数类型 + 请求字面量锚点，0 命中再落到上游 5.5.9 的结构锚点（6 参 +
        // Object 返回 + 构造 CloudResult$Success(CloudParams)）。两个 key 不同，避免旧负缓存。
        val primary: List<Method> = optionalMemberList<Method>("DisableCloudCheck_Fetch_5.5.5") {
            it.findMethod {
                matcher {
                    paramCount = 6
                    paramTypes(
                        Context::class.java,
                        null,
                        Int::class.javaPrimitiveType,
                        findClass("com.miui.packageInstaller.model.ApkInfo"),
                        HashMap::class.java,
                        null
                    )
                    usingStrings("device_type", "installationMode", "apk_bit")
                    returnType = Any::class.java.name
                }
            }
        }
        if (primary.isNotEmpty()) {
            primary
        } else {
            // key 加 5.5.9 版本后缀：旧 matcher 在 lists 缓存组里给 "DisableCloudCheck#DisableCloudCheck_Fetch"
            // 写过空列表，沿用同名 key 会直接命中旧负缓存、绕过新查询。
            optionalMemberList<Method>("DisableCloudCheck_Fetch_5.5.9") {
                it.findMethod {
                    matcher {
                        paramCount = 6
                        returnType = Any::class.java.name
                        addInvoke("Lcom/miui/packageInstaller/model/CloudResult\$Success;-><init>(Lcom/miui/packageInstaller/model/CloudParams;)V")
                    }
                }
            }
        }
    }

    override fun init() {
        hookCloudCheck()
        hookNetworkErrorRiskTip()
    }

    /**
     * 云控取数（suspend）方法置为「始终成功」。
     */
    private fun hookCloudCheck() {
        if (fetchMethods.isEmpty()) {
            XposedLog.w(TAG, getPackageName(), "cloud check fetch is absent in this ROM; skip")
            return
        }

        fetchMethods.forEach { method ->
            try {
                method.createHook {
                    replace { param ->
                        try {
                            val cloudParamsClass = findClass("com.miui.packageInstaller.model.CloudParams")
                            val cloudParamsInstance = cloudParamsClass.newInstance()

                            val successClass = findClass("com.miui.packageInstaller.model.CloudResult\$Success")
                            val successConstructor = successClass.getDeclaredConstructor(cloudParamsClass)

                            successConstructor.newInstance(cloudParamsInstance)
                        } catch (e: Exception) {
                            BaseHook.invokeOriginalMethod(
                                param.executable as Method,
                                param.thisObject,
                                param.args
                            )
                        }
                    }
                }
            } catch (e: Exception) {
                XposedLog.e(TAG, getPackageName(), "hook 云校验请求 $method 失败", e)
            }
        }
    }

    /**
     * 兜底：万一云校验 hook 在新版本上又失配，安装页仍会走 `t2.r#a2(q2.l)`，两条分支都装不上。
     * 这里把 `a2` 换成 `e2`：只显示一个安装按钮，点击直接安装
     * （setupInstallButton(..., needDoubleCheck = false)），不再弹「网络环境不佳」。
     *
     * 类名/方法名是 R8 混淆产物，找不到就只打 W：5.5.9 起这段 UI 已被上游删除，
     * 当前 ROM 上找不到属于正常情况，不能当成功能失效刷 E。
     * 注意 dex 里真实类名是小写 `Lt2/r;`：jadx 在 Windows 上把 t2/ 与 T2/ 输出进同一目录，
     * 照目录名写成 "T2.r" 会找不到类。
     */
    private fun hookNetworkErrorRiskTip() {
        val page = findClassIfExists("t2.r") ?: findClassIfExists("T2.r")
        if (page == null) {
            XposedLog.w(TAG, getPackageName(), "未找到安装页类 t2.r，网络风险弹窗兜底跳过")
            return
        }
        val declared = page.declaredMethods
        val networkTip = declared.firstOrNull { it.name == "a2" && it.parameterCount == 1 }
        val plainInstall = networkTip?.let { tip ->
            declared.firstOrNull {
                it.name == "e2" && it.parameterTypes.contentEquals(tip.parameterTypes)
            }
        }
        if (networkTip == null || plainInstall == null) {
            XposedLog.w(TAG, getPackageName(), "${page.name} 的 a2/e2 未找到，网络风险弹窗兜底跳过")
            return
        }
        try {
            networkTip.createHook {
                replace { param -> plainInstall.invoke(param.thisObject, *param.args) }
            }
        } catch (e: Exception) {
            XposedLog.e(TAG, getPackageName(), "hook ${page.name}#a2 失败", e)
        }
    }
}
