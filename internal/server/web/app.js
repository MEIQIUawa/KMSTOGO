"use strict";

const { createApp, ref, reactive, computed, watch, onMounted, onBeforeUnmount } = Vue;

/* --------------------------------------------------------------------------
 * 离线 SHA-256（仅用于登录前的人机验证工作量证明，不依赖 WebCrypto/外网）
 * -------------------------------------------------------------------------- */
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const _shaBuf = new Uint8Array(1024);
const _shaW = new Uint32Array(64);

function sha256HexAscii(str) {
  const len = str.length;
  const total = ((len + 9 + 63) >> 6) << 6;
  const buf = _shaBuf;
  for (let i = 0; i < len; i++) buf[i] = str.charCodeAt(i) & 0xff;
  buf[len] = 0x80;
  for (let i = len + 1; i < total; i++) buf[i] = 0;
  const bits = len * 8;
  buf[total - 8] = 0;
  buf[total - 7] = 0;
  buf[total - 6] = 0;
  buf[total - 5] = 0;
  buf[total - 4] = (bits >>> 24) & 255;
  buf[total - 3] = (bits >>> 16) & 255;
  buf[total - 2] = (bits >>> 8) & 255;
  buf[total - 1] = bits & 255;

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = _shaW;
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = (buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
  }
  const hex = (v) => (v >>> 0).toString(16).padStart(8, "0");
  return hex(h0) + hex(h1) + hex(h2) + hex(h3) + hex(h4) + hex(h5) + hex(h6) + hex(h7);
}

// 寻找 nonce，使 sha256(token + ":" + nonce) 以 difficulty 个十六进制 0 开头。
async function solvePow(token, difficulty) {
  const prefix = token + ":";
  const zeros = "0".repeat(difficulty);
  let nonce = 0;
  for (;;) {
    for (let i = 0; i < 2048; i++, nonce++) {
      if (sha256HexAscii(prefix + nonce).startsWith(zeros)) return String(nonce);
    }
    await new Promise((r) => setTimeout(r, 0));
  }
}

const template = `
<div id="shell">
  <!-- ===================== 登录后的管理后台 ===================== -->
  <el-container v-if="showAdmin" class="app-shell" style="height:100%">
    <el-aside width="220px" class="aside">
      <div class="brand">
        <img class="logo-mark" src="/logo.svg" width="32" height="32" alt="KMS TO GO" />
        <span class="brand-name">KMS TO GO</span>
      </div>
      <div class="menu-caption">控制台</div>
      <el-menu :default-active="activeMenu" @select="activeMenu = $event">
        <el-menu-item index="dashboard"><el-icon><Odometer /></el-icon><span>概览</span></el-menu-item>
        <el-menu-item index="products"><el-icon><Goods /></el-icon><span>产品列表</span></el-menu-item>
        <el-menu-item index="clients"><el-icon><User /></el-icon><span>客户端</span></el-menu-item>
        <el-menu-item index="activity"><el-icon><List /></el-icon><span>活动日志</span></el-menu-item>
        <el-menu-item index="settings"><el-icon><Setting /></el-icon><span>服务器设置</span></el-menu-item>
        <el-menu-item index="security"><el-icon><Lock /></el-icon><span>安全设置</span></el-menu-item>
      </el-menu>
      <div class="aside-footer">
        <div class="footer-line">KMS v4 / v5 / v6</div>
        <div class="footer-sub">支持 Server 2025 · Office 2024</div>
      </div>
    </el-aside>

    <el-container class="right">
      <el-header class="main-header" height="56px">
        <div class="crumb">
          <span>控制台</span>
          <span class="sep">/</span>
          <h1>{{ menuTitle }}</h1>
        </div>
        <div class="header-right">
          <span class="hint">每 5 秒自动刷新</span>
          <el-button text class="refresh-btn" title="立即刷新" @click="loadAll"><el-icon><Refresh /></el-icon></el-button>
          <el-tag :type="online ? 'success' : 'danger'" effect="light" round>
            {{ online ? '运行中' : '连接失败' }}
          </el-tag>
          <el-divider direction="vertical" />
          <span class="header-user"><el-icon><UserFilled /></el-icon>{{ auth.username }}</span>
          <el-button size="small" plain @click="logout">退出登录</el-button>
        </div>
      </el-header>

      <el-main class="main-body">
        <!-- 概览 -->
        <div v-show="activeMenu === 'dashboard'">
          <div class="stat-cards">
            <el-card class="stat-card" shadow="never">
              <div class="stat-inner">
                <div class="stat-icon blue"><el-icon><Timer /></el-icon></div>
                <div>
                  <div class="label">运行时长</div>
                  <div class="value">{{ fmtDuration(status.stats.uptime_seconds) }}</div>
                </div>
              </div>
            </el-card>
            <el-card class="stat-card" shadow="never">
              <div class="stat-inner">
                <div class="stat-icon cyan"><el-icon><Tickets /></el-icon></div>
                <div>
                  <div class="label">总请求数</div>
                  <div class="value">{{ status.stats.total_requests }}</div>
                </div>
              </div>
            </el-card>
            <el-card class="stat-card" shadow="never">
              <div class="stat-inner">
                <div class="stat-icon green"><el-icon><CircleCheck /></el-icon></div>
                <div>
                  <div class="label">已激活</div>
                  <div class="value ok">{{ status.stats.accepted }}</div>
                </div>
              </div>
            </el-card>
            <el-card class="stat-card" shadow="never">
              <div class="stat-inner">
                <div class="stat-icon red"><el-icon><CircleClose /></el-icon></div>
                <div>
                  <div class="label">已拒绝</div>
                  <div class="value bad">{{ status.stats.rejected }}</div>
                </div>
              </div>
            </el-card>
          </div>

          <el-row :gutter="16">
            <el-col :xs="24" :lg="12">
              <el-card class="section-card" shadow="never">
                <template #header><div class="panel-toolbar"><span class="title">激活产品分布</span></div></template>
                <el-empty v-if="!status.stats.products.length" description="暂无激活请求" :image-size="60" />
                <div v-for="p in status.stats.products" :key="p.name" class="chart-row">
                  <div class="chart-name" :title="p.name">{{ p.name }}</div>
                  <el-progress :percentage="pct(p.count)" :stroke-width="10" :show-text="false" color="#0052d9" />
                  <div class="chart-count">{{ p.count }}</div>
                </div>
              </el-card>
            </el-col>
            <el-col :xs="24" :lg="12">
              <el-card class="section-card" shadow="never">
                <template #header><div class="panel-toolbar"><span class="title">最近活动</span></div></template>
                <el-timeline v-if="recentActivity.length">
                  <el-timeline-item v-for="a in recentActivity" :key="a.time + a.ip" :type="a.rejected ? 'danger' : 'success'" :timestamp="fmtTime(a.time)" placement="top">
                    <span>{{ a.product || a.ip }}</span>
                    <span class="muted"> · {{ a.ip }}</span>
                    <el-tag v-if="a.rejected" type="danger" size="small">拒绝</el-tag>
                  </el-timeline-item>
                </el-timeline>
                <el-empty v-else description="暂无活动" :image-size="60" />
              </el-card>
            </el-col>
          </el-row>
        </div>

        <!-- 产品 -->
        <div v-show="activeMenu === 'products'">
          <el-card shadow="never">
            <div class="panel-toolbar" style="margin-bottom:14px">
              <span class="title">KMS 产品列表（{{ filteredProducts.length }} 项）</span>
              <el-input v-model="productFilter" placeholder="搜索名称或 GUID" clearable style="width:280px">
                <template #prefix><el-icon><Search /></el-icon></template>
              </el-input>
            </div>
            <el-table :data="pagedProducts" stripe size="small" max-height="560">
              <el-table-column prop="name" label="名称" min-width="220" show-overflow-tooltip />
              <el-table-column prop="type" label="类型" width="90">
                <template #default="scope"><el-tag size="small" :type="scope.row.type === 'KMS' ? 'primary' : 'info'" effect="light">{{ scope.row.type }}</el-tag></template>
              </el-table-column>
              <el-table-column prop="guid" label="GUID" min-width="280"><template #default="scope"><span class="mono">{{ scope.row.guid }}</span></template></el-table-column>
              <el-table-column prop="epid_index" label="ePID 索引" width="100" align="center" />
              <el-table-column prop="n_count_policy" label="客户端阈值" width="110" align="center" />
            </el-table>
            <div class="pager">
              <el-pagination background layout="prev, pager, next, sizes" :total="filteredProducts.length" :page-size="productPageSize" v-model:current-page="productPage" :page-sizes="[10,20,50,100]" v-model:page-size="productPageSize" />
            </div>
          </el-card>
        </div>

        <!-- 客户端 -->
        <div v-show="activeMenu === 'clients'">
          <el-card shadow="never">
            <div class="panel-toolbar" style="margin-bottom:14px"><span class="title">客户端（{{ status.stats.clients.length }} 个）</span></div>
            <el-table :data="pagedClients" stripe size="small" max-height="560">
              <el-table-column prop="cmid" label="客户端 ID" min-width="300"><template #default="scope"><span class="mono">{{ scope.row.cmid }}</span></template></el-table-column>
              <el-table-column prop="ip" label="IP" width="150" />
              <el-table-column prop="product" label="产品" min-width="180" show-overflow-tooltip />
              <el-table-column prop="workstation" label="主机名" min-width="140" show-overflow-tooltip />
              <el-table-column prop="count" label="请求次数" width="100" align="center" />
              <el-table-column label="最近时间" width="170"><template #default="scope">{{ fmtTime(scope.row.last_seen) }}</template></el-table-column>
            </el-table>
            <div class="pager">
              <el-pagination background layout="prev, pager, next" :total="status.stats.clients.length" :page-size="clientPageSize" v-model:current-page="clientPage" />
            </div>
          </el-card>
        </div>

        <!-- 活动日志 -->
        <div v-show="activeMenu === 'activity'">
          <el-card shadow="never">
            <div class="panel-toolbar" style="margin-bottom:14px"><span class="title">活动日志（{{ status.stats.activity.length }} 条）</span></div>
            <el-table :data="pagedActivity" stripe size="small" max-height="560">
              <el-table-column label="时间" width="170"><template #default="scope">{{ fmtTime(scope.row.time) }}</template></el-table-column>
              <el-table-column prop="ip" label="IP" width="150" />
              <el-table-column label="版本" width="80" align="center"><template #default="scope"><el-tag size="small" type="info" effect="light">v{{ scope.row.version }}</el-tag></template></el-table-column>
              <el-table-column prop="product" label="产品" min-width="200" show-overflow-tooltip />
              <el-table-column prop="workstation" label="主机名" min-width="140" show-overflow-tooltip />
              <el-table-column label="结果" width="90" align="center">
                <template #default="scope"><el-tag size="small" :type="scope.row.rejected ? 'danger' : 'success'" effect="light">{{ scope.row.rejected ? '拒绝' : '接受' }}</el-tag></template>
              </el-table-column>
            </el-table>
            <div class="pager">
              <el-pagination background layout="prev, pager, next" :total="status.stats.activity.length" :page-size="activityPageSize" v-model:current-page="activityPage" />
            </div>
          </el-card>
        </div>

        <!-- 服务器设置 -->
        <div v-show="activeMenu === 'settings'">
          <el-card class="settings-card" shadow="never">
            <template #header><div class="panel-toolbar"><span class="title">服务器设置</span></div></template>
            <el-form :model="form" label-width="160px" label-position="left">
              <el-form-item label="KMS 监听地址"><el-input v-model="form.listen" placeholder=":1688" /></el-form-item>
              <el-form-item label="Web 监听地址"><el-input v-model="form.web_listen" placeholder=":8081" /></el-form-item>
              <el-form-item label="ePID 随机级别">
                <el-select v-model="form.randomization_level" style="width:100%">
                  <el-option label="0 - 固定" :value="0" />
                  <el-option label="1 - 启动时随机" :value="1" />
                  <el-option label="2 - 每次请求随机" :value="2" />
                </el-select>
              </el-form-item>
              <el-form-item label="LCID"><el-input-number v-model="form.lcid" :min="0" style="width:100%" /></el-form-item>
              <el-form-item label="主机版本号"><el-input-number v-model="form.host_build" :min="0" style="width:100%" /></el-form-item>
              <el-form-item label="白名单级别">
                <el-select v-model="form.whitelisting_level" style="width:100%">
                  <el-option label="0 - 关闭" :value="0" />
                  <el-option label="1 - 拒绝未知产品" :value="1" />
                  <el-option label="2 - 也拒绝零售/测试版" :value="2" />
                </el-select>
              </el-form-item>
              <el-form-item label="校验客户端时间"><el-switch v-model="form.check_client_time" /></el-form-item>
              <el-form-item label="激活间隔（分钟）"><el-input-number v-model="form.vl_activation_interval" :min="1" style="width:100%" /></el-form-item>
              <el-form-item label="续期间隔（分钟）"><el-input-number v-model="form.vl_renewal_interval" :min="1" style="width:100%" /></el-form-item>
              <el-form-item label="HWID"><el-input v-model="form.hwid" placeholder="3a1c049600b60076" /></el-form-item>
              <el-form-item>
                <el-button type="primary" :loading="saving" @click="saveConfig">保存并应用</el-button>
                <span v-if="saveMsg" :style="{ color: saveOk ? '#00a870' : '#e34d59', marginLeft: '12px' }">{{ saveMsg }}</span>
              </el-form-item>
            </el-form>
          </el-card>

          <el-card class="settings-card" shadow="never" style="margin-top:16px">
            <template #header><div class="panel-toolbar"><span class="title">数据记录</span></div></template>
            <p class="muted" style="margin-top:0;line-height:1.7">
              激活统计、客户端与活动日志会持久化保存到服务端数据文件，重启服务后仍会保留。清除后将重置总请求数、已激活、已拒绝、产品分布、客户端与活动日志，且不可恢复。
            </p>
            <el-button type="danger" plain :loading="clearing" @click="clearStats">清除全部记录</el-button>
          </el-card>
        </div>

        <!-- 安全设置 -->
        <div v-show="activeMenu === 'security'">
          <el-row :gutter="16">
            <el-col :xs="24" :lg="12">
              <el-card class="section-card" shadow="never">
                <template #header><div class="panel-toolbar"><span class="title">操作员账号</span></div></template>
                <el-descriptions :column="1" border size="small">
                  <el-descriptions-item label="用户名">{{ auth.username }}</el-descriptions-item>
                  <el-descriptions-item label="两步验证">
                    <el-tag :type="auth.totp_enabled ? 'success' : 'info'" size="small" effect="light">{{ auth.totp_enabled ? '已启用' : '未启用' }}</el-tag>
                  </el-descriptions-item>
                  <el-descriptions-item label="密码最近修改">{{ fmtTime(auth.updated_at) }}</el-descriptions-item>
                </el-descriptions>
              </el-card>

              <el-card class="section-card" shadow="never">
                <template #header><div class="panel-toolbar"><span class="title">修改密码</span></div></template>
                <el-form label-position="top">
                  <el-form-item label="当前密码"><el-input v-model="pwd.current" type="password" show-password autocomplete="current-password" /></el-form-item>
                  <el-form-item label="新密码"><el-input v-model="pwd.next" type="password" show-password autocomplete="new-password" placeholder="至少 10 位，包含大小写字母、数字、特殊字符中的三类" /></el-form-item>
                  <el-form-item label="确认新密码"><el-input v-model="pwd.confirm" type="password" show-password autocomplete="new-password" @keyup.enter="submitPassword(false)" /></el-form-item>
                  <el-alert v-if="pwd.error" :title="pwd.error" type="error" show-icon :closable="false" style="margin-bottom:14px" />
                  <el-button type="primary" :loading="pwd.saving" @click="submitPassword(false)">保存新密码</el-button>
                </el-form>
              </el-card>

              <el-card class="section-card" shadow="never">
                <template #header><div class="panel-toolbar"><span class="title">强制修改密码</span></div></template>
                <p class="muted" style="margin-top:0;line-height:1.7">开启后，当前会话及后续所有登录都必须先修改密码，才能继续访问管理后台。适合怀疑密码泄露或需要强制轮换密码时使用。</p>
                <el-button type="warning" plain @click="forceChange">强制立即修改密码</el-button>
              </el-card>
            </el-col>

            <el-col :xs="24" :lg="12">
              <el-card class="section-card" shadow="never">
                <template #header><div class="panel-toolbar"><span class="title">两步验证（TOTP）</span></div></template>
                <template v-if="auth.totp_enabled">
                  <el-alert type="success" title="两步验证已启用" :closable="false" show-icon description="登录时需要输入验证器 App 生成的 6 位动态码。" style="margin-bottom:16px" />
                  <el-form label-position="top">
                    <el-form-item label="当前密码"><el-input v-model="totpDisable.password" type="password" show-password autocomplete="current-password" /></el-form-item>
                    <el-form-item label="动态码"><el-input v-model="totpDisable.code" maxlength="6" placeholder="6 位 TOTP 动态码" @keyup.enter="disableTOTP" /></el-form-item>
                    <el-button type="danger" plain :loading="totpDisable.loading" @click="disableTOTP">关闭两步验证</el-button>
                  </el-form>
                </template>
                <template v-else>
                  <div v-if="!totpSetup">
                    <p class="muted" style="margin-top:0;line-height:1.7">绑定 Microsoft Authenticator、Google Authenticator 等 TOTP 验证器 App，登录时增加一道动态码校验。</p>
                    <el-button type="primary" :loading="totpSetupLoading" @click="startTOTPSetup">生成绑定密钥</el-button>
                  </div>
                  <div v-else>
                    <p class="muted" style="margin-top:0">1. 使用验证器 App 扫描二维码，或手动添加账号（基于时间，6 位，30 秒）：</p>
                    <div v-if="totpQrSvg" class="totp-qr" v-html="totpQrSvg"></div>
                    <div class="totp-field">
                      <span class="totp-label">密钥</span>
                      <span class="mono totp-secret">{{ totpSetup.secret }}</span>
                      <el-button text type="primary" size="small" @click="copyText(totpSetup.secret, '密钥已复制')">复制</el-button>
                    </div>
                    <div class="totp-field">
                      <span class="totp-label">URI</span>
                      <span class="mono totp-uri">{{ totpSetup.otpauth_uri }}</span>
                      <el-button text type="primary" size="small" @click="copyText(totpSetup.otpauth_uri, 'URI 已复制')">复制</el-button>
                    </div>
                    <p class="muted">2. 输入验证器当前显示的 6 位动态码完成绑定：</p>
                    <div class="totp-enable-row">
                      <el-input v-model="totpEnableCode" maxlength="6" placeholder="6 位动态码" style="width:180px" @keyup.enter="enableTOTP" />
                      <el-button type="primary" :loading="totpEnableLoading" @click="enableTOTP">启用两步验证</el-button>
                      <el-button text @click="cancelTOTPSetup">取消</el-button>
                    </div>
                  </div>
                </template>
              </el-card>

              <el-card class="section-card" shadow="never">
                <template #header><div class="panel-toolbar"><span class="title">登录保护说明</span></div></template>
                <ul class="sec-tips">
                  <li>登录前由浏览器本地完成 SHA-256 工作量证明（无痕人机验证），不依赖任何外网服务，内网环境同样可用。</li>
                  <li>会话使用 HttpOnly + SameSite=Strict Cookie，写操作带 CSRF Token 校验。</li>
                  <li>密码使用 PBKDF2-HMAC-SHA256（210,000 次迭代）加盐存储。</li>
                  <li>连续登录失败 5 次将临时锁定账号，并对来源 IP 限流。</li>
                </ul>
              </el-card>
            </el-col>
          </el-row>
        </div>
      </el-main>
    </el-container>
  </el-container>

  <!-- ===================== 强制修改密码 ===================== -->
  <div v-else-if="auth.authenticated && auth.must_change_password" class="auth-page">
    <div class="auth-card">
      <div class="auth-brand">
        <img class="logo-mark" src="/logo.svg" width="32" height="32" alt="KMS TO GO" />
        <span class="brand-name">KMS TO GO</span>
      </div>
      <h2>请修改密码</h2>
      <p class="auth-sub">为保障安全，首次登录或管理员强制要求时，需先设置新密码才能进入管理后台。</p>
      <el-form label-position="top">
        <el-form-item label="当前密码">
          <el-input v-model="pwd.current" type="password" show-password size="large" autocomplete="current-password" placeholder="输入当前密码" />
        </el-form-item>
        <el-form-item label="新密码">
          <el-input v-model="pwd.next" type="password" show-password size="large" autocomplete="new-password" placeholder="至少 10 位，包含大小写字母、数字、特殊字符中的三类" />
        </el-form-item>
        <el-form-item label="确认新密码">
          <el-input v-model="pwd.confirm" type="password" show-password size="large" autocomplete="new-password" @keyup.enter="submitPassword(true)" />
        </el-form-item>
        <el-alert v-if="pwd.error" :title="pwd.error" type="error" show-icon :closable="false" style="margin-bottom:14px" />
        <el-button type="primary" size="large" style="width:100%" :loading="pwd.saving" @click="submitPassword(true)">保存新密码并进入后台</el-button>
      </el-form>
      <div class="auth-foot">
        <span class="muted">操作员：{{ auth.username }}</span>
        <a href="javascript:void(0)" @click="logout">退出登录</a>
      </div>
    </div>
  </div>

  <!-- ===================== 登录页 ===================== -->
  <div v-else-if="page === 'login'" class="auth-page">
    <div class="auth-card">
      <div class="auth-brand">
        <img class="logo-mark" src="/logo.svg" width="32" height="32" alt="KMS TO GO" />
        <span class="brand-name">KMS TO GO</span>
      </div>
      <h2>操作员登录</h2>
      <p class="auth-sub">登录后可进入管理后台，修改密码、绑定两步验证并调整 KMS 服务设置。</p>
      <el-form @submit.prevent>
        <el-form-item label="用户名">
          <el-input v-model="login.username" size="large" autocomplete="username" placeholder="操作员用户名" />
        </el-form-item>
        <el-form-item label="密码">
          <el-input v-model="login.password" size="large" type="password" show-password autocomplete="current-password" placeholder="请输入密码" @keyup.enter="submitLogin" />
        </el-form-item>
        <el-form-item v-if="auth.totp_enabled" label="两步验证动态码">
          <el-input v-model="login.totp" size="large" maxlength="6" placeholder="6 位 TOTP 动态码" @keyup.enter="submitLogin" />
        </el-form-item>
        <el-alert v-if="login.error" :title="login.error" type="error" show-icon :closable="false" style="margin-bottom:14px" />
        <el-button type="primary" size="large" style="width:100%" :loading="login.loading" @click="submitLogin">
          {{ login.loading ? (login.stage || '登录中…') : '登录' }}
        </el-button>
      </el-form>
      <div class="auth-foot">
        <span class="muted">无痕人机验证 · 本地离线运行</span>
        <a href="javascript:void(0)" @click="page = 'home'">返回激活码一览</a>
      </div>
      <el-alert type="info" :closable="false" show-icon style="margin-top:16px" title="首次部署的初始账号与密码见服务端启动日志，首次登录后必须修改密码。" />
    </div>
  </div>

  <!-- ===================== 公开首页：激活码一览 ===================== -->
  <div v-else class="public-shell">
    <header class="pub-header">
      <div class="pub-header-inner">
        <div class="brand">
          <img class="logo-mark" src="/logo.svg" width="32" height="32" alt="KMS TO GO" />
          <span class="brand-name">KMS TO GO</span>
        </div>
        <el-button type="primary" plain size="small" @click="openLogin">操作员登录</el-button>
      </div>
    </header>

    <main class="pub-main">
      <div class="pub-head">
        <div>
          <h1>激活码一览</h1>
          <p class="pub-sub">Windows 与 Office 各版本 KMS 客户端安装密钥（GVLK），支持按名称或激活码搜索</p>
        </div>
        <el-input v-model="keyQuery" clearable class="pub-search" placeholder="搜索名称，如 Windows 11 专业版、Office 2021">
          <template #prefix><el-icon><Search /></el-icon></template>
        </el-input>
      </div>

      <div class="pub-toolbar">
        <div class="cat-tabs">
          <button v-for="c in keyCategories" :key="c" :class="['cat-tab', { active: keyCategory === c }]" @click="keyCategory = c">{{ c }}</button>
        </div>
        <span class="pub-count muted">{{ filteredKeys.length }} 条</span>
      </div>

      <el-card shadow="never" class="pub-card" v-loading="keysLoading">
        <el-table :data="pagedKeys" stripe size="small" max-height="620">
          <el-table-column label="系统 / 软件" width="150">
            <template #default="scope">
              <el-tag size="small" effect="light" :type="catTagType(scope.row.category)">{{ scope.row.product }}</el-tag>
            </template>
          </el-table-column>
          <el-table-column prop="name" label="版本" min-width="220" show-overflow-tooltip />
          <el-table-column label="激活码（GVLK）" min-width="320">
            <template #default="scope">
              <span class="mono key-text">{{ scope.row.key }}</span>
              <el-button text type="primary" size="small" class="copy-btn" @click="copyText(scope.row.key, '激活码已复制')">复制</el-button>
            </template>
          </el-table-column>
        </el-table>
        <el-empty v-if="!keysLoading && !filteredKeys.length" description="没有匹配的激活码" :image-size="64" />
        <div class="pager" v-if="filteredKeys.length">
          <el-pagination background layout="prev, pager, next, total" :total="filteredKeys.length" :page-size="keyPageSize" v-model:current-page="keyPage" />
        </div>
      </el-card>

      <el-collapse class="pub-help">
        <el-collapse-item title="如何使用 GVLK 激活" name="help">
          <div class="help-grid">
            <div>
              <div class="help-title">Windows（管理员命令提示符）</div>
              <pre class="cmd">slmgr /ipk XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
slmgr /skms &lt;KMS服务器地址&gt;
slmgr /ato</pre>
            </div>
            <div>
              <div class="help-title">Office（管理员命令提示符）</div>
              <pre class="cmd">cscript ospp.vbs /inpkey:XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
cscript ospp.vbs /sethst:&lt;KMS服务器地址&gt;
cscript ospp.vbs /act</pre>
            </div>
          </div>
          <p class="muted help-note">将上表激活码替换到命令中，KMS 服务器地址填写本服务部署的 IP 或域名（默认端口 1688）。</p>
        </el-collapse-item>
      </el-collapse>
    </main>
  </div>
</div>`;

const app = createApp({
  template,
  setup() {
    /* ---------------- 认证状态 ---------------- */
    const page = ref("home");
    const auth = reactive({
      authenticated: false,
      username: "admin",
      must_change_password: false,
      totp_enabled: false,
      totp_pending: false,
      csrf_token: "",
      updated_at: "",
    });

    const login = reactive({ username: "admin", password: "", totp: "", error: "", loading: false, stage: "" });
    const pwd = reactive({ current: "", next: "", confirm: "", error: "", saving: false });

    function applyUser(u) {
      if (!u) return;
      if (typeof u.authenticated === "boolean") auth.authenticated = u.authenticated;
      if (u.username) auth.username = u.username;
      if (typeof u.must_change_password === "boolean") auth.must_change_password = u.must_change_password;
      if (typeof u.totp_enabled === "boolean") auth.totp_enabled = u.totp_enabled;
      if (typeof u.totp_pending === "boolean") auth.totp_pending = u.totp_pending;
      if (u.updated_at) auth.updated_at = u.updated_at;
      if (u.csrf_token) auth.csrf_token = u.csrf_token;
    }

    function resetAuthForGuest() {
      auth.authenticated = false;
      auth.must_change_password = false;
      auth.csrf_token = "";
      auth.updated_at = "";
      pwd.current = ""; pwd.next = ""; pwd.confirm = ""; pwd.error = "";
      totpSetup.value = null;
      totpEnableCode.value = "";
      totpDisable.password = ""; totpDisable.code = "";
      activeMenu.value = "dashboard";
    }

    /* ---------------- 通用请求 ---------------- */
    async function api(url, opts = {}) {
      const method = (opts.method || "GET").toUpperCase();
      const headers = Object.assign({}, opts.headers || {});
      if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
      if (method !== "GET" && method !== "HEAD" && auth.csrf_token) headers["X-CSRF-Token"] = auth.csrf_token;
      const r = await fetch(url, Object.assign({ credentials: "same-origin" }, opts, { method, headers }));
      const text = await r.text();
      let data = null;
      try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
      if (!r.ok) {
        const err = new Error((data && data.error) || text || r.statusText);
        err.code = data && data.code;
        err.status = r.status;
        err.retry_after = data && data.retry_after;
        throw err;
      }
      return data;
    }

    /* ---------------- 后台状态 ---------------- */
    const activeMenu = ref("dashboard");
    const online = ref(true);
    const status = ref({ config: {}, stats: { uptime_seconds: 0, total_requests: 0, accepted: 0, rejected: 0, products: [], clients: [], activity: [] } });
    const products = ref({ kms: [], sku: [] });

    const productFilter = ref("");
    const productPage = ref(1);
    const productPageSize = ref(10);
    const clientPage = ref(1);
    const clientPageSize = ref(10);
    const activityPage = ref(1);
    const activityPageSize = ref(15);

    const saving = ref(false);
    const saveMsg = ref("");
    const saveOk = ref(true);
    const clearing = ref(false);

    const form = reactive({
      listen: ":1688",
      web_listen: ":8081",
      randomization_level: 1,
      lcid: 0,
      host_build: 0,
      whitelisting_level: 0,
      check_client_time: false,
      vl_activation_interval: 120,
      vl_renewal_interval: 10080,
      hwid: "3a1c049600b60076",
    });

    const showAdmin = computed(() => auth.authenticated && !auth.must_change_password);

    const menuTitle = computed(() => ({
      dashboard: "概览",
      products: "产品列表",
      clients: "客户端",
      activity: "活动日志",
      settings: "服务器设置",
      security: "安全设置",
    }[activeMenu.value] || "概览"));

    const maxProduct = computed(() => {
      const list = status.value.stats.products;
      return list.length ? list[0].count : 1;
    });
    const pct = (c) => Math.round((c / maxProduct.value) * 100);
    const recentActivity = computed(() => [...status.value.stats.activity].reverse().slice(0, 8));

    const productList = computed(() => [
      ...products.value.kms.map((p) => ({ ...p, type: "KMS" })),
      ...products.value.sku.map((p) => ({ ...p, type: "SKU" })),
    ]);
    const filteredProducts = computed(() => {
      const q = productFilter.value.trim().toLowerCase();
      if (!q) return productList.value;
      return productList.value.filter((p) => p.name.toLowerCase().includes(q) || p.guid.toLowerCase().includes(q));
    });
    const pagedProducts = computed(() => filteredProducts.value.slice((productPage.value - 1) * productPageSize.value, productPage.value * productPageSize.value));
    const pagedClients = computed(() => status.value.stats.clients.slice((clientPage.value - 1) * clientPageSize.value, clientPage.value * clientPageSize.value));
    const pagedActivity = computed(() => [...status.value.stats.activity].reverse().slice((activityPage.value - 1) * activityPageSize.value, activityPage.value * activityPageSize.value));

    const fmtTime = (t) => (t ? new Date(t).toLocaleString("zh-CN", { hour12: false }) : "-");
    const fmtDuration = (s) => {
      s = Math.max(0, Math.floor(s || 0));
      // 单位阶梯：年（12 个月）、月（30 天）、天、小时、分、秒
      const units = [
        ["年", 12 * 30 * 86400],
        ["个月", 30 * 86400],
        ["天", 86400],
        ["小时", 3600],
        ["分", 60],
        ["秒", 1],
      ];
      const values = [];
      let rest = s;
      for (const [label, secs] of units) {
        values.push([label, Math.floor(rest / secs)]);
        rest %= secs;
      }
      // 从最高的非零单位开始，只展示三个连续单位；全为 0 时显示 0 秒
      let start = values.findIndex(([, v]) => v > 0);
      if (start < 0) start = values.length - 1;
      return values.slice(start, start + 3).map(([label, v]) => `${v} ${label}`).join(" ");
    };

    async function loadStatus() {
      if (!auth.authenticated || auth.must_change_password) return;
      try {
        status.value = await api("/api/status");
        online.value = true;
      } catch (e) {
        if (!handleAuthError(e)) online.value = false;
      }
    }
    async function loadProducts() {
      if (!auth.authenticated || auth.must_change_password) return;
      try {
        products.value = await api("/api/products");
      } catch (e) { handleAuthError(e); }
    }
    async function loadConfig() {
      if (!auth.authenticated || auth.must_change_password) return;
      try {
        Object.assign(form, await api("/api/config"));
      } catch (e) { handleAuthError(e); }
    }
    async function loadAll() {
      if (!auth.authenticated || auth.must_change_password) return;
      await Promise.allSettled([loadStatus(), loadProducts(), loadConfig()]);
    }

    async function saveConfig() {
      saving.value = true;
      saveMsg.value = "";
      try {
        await api("/api/config", { method: "PUT", body: JSON.stringify(form) });
        saveOk.value = true;
        saveMsg.value = "已保存并应用（监听地址变更需重启生效）";
      } catch (e) {
        if (handleAuthError(e)) return;
        saveOk.value = false;
        saveMsg.value = "保存失败：" + e.message;
      } finally {
        saving.value = false;
      }
    }

    async function clearStats() {
      try {
        await ElementPlus.ElMessageBox.confirm(
          "确定清除全部统计与活动记录吗？该操作不可恢复。",
          "清除全部记录",
          { type: "warning", confirmButtonText: "清除", cancelButtonText: "取消" }
        );
      } catch (e) {
        return;
      }
      clearing.value = true;
      try {
        const res = await api("/api/stats", { method: "DELETE" });
        if (res && res.stats) {
          status.value = Object.assign({}, status.value, { stats: res.stats });
        } else {
          await loadStatus();
        }
        clientPage.value = 1;
        activityPage.value = 1;
        ElementPlus.ElMessage.success("已清除全部记录");
      } catch (e) {
        if (!handleAuthError(e)) ElementPlus.ElMessage.error("清除失败：" + e.message);
      } finally {
        clearing.value = false;
      }
    }

    let refreshing = false;
    async function refreshAuth() {
      if (refreshing) return;
      refreshing = true;
      try {
        const me = await api("/api/auth/me");
        if (me && me.authenticated) {
          applyUser(me);
          if (!auth.must_change_password) await loadAll();
        } else {
          resetAuthForGuest();
          if (me) auth.totp_enabled = !!me.totp_enabled;
          page.value = "login";
        }
      } catch (e) {
        /* 网络异常时保留现状 */
      } finally {
        refreshing = false;
      }
    }

    function handleAuthError(e) {
      if (!e) return false;
      if (e.code === "unauthorized" || e.code === "password_change_required") {
        refreshAuth();
        return true;
      }
      return false;
    }

    /* ---------------- 登录 / 登出 ---------------- */
    function openLogin() {
      login.error = "";
      login.password = "";
      login.totp = "";
      page.value = "login";
      api("/api/auth/me").then((me) => {
        if (me && !me.authenticated) auth.totp_enabled = !!me.totp_enabled;
      }).catch(() => {});
    }

    async function submitLogin() {
      if (login.loading) return;
      login.error = "";
      if (!login.username.trim() || !login.password) {
        login.error = "请输入用户名和密码";
        return;
      }
      if (auth.totp_enabled && !login.totp.trim()) {
        login.error = "请输入两步验证动态码";
        return;
      }
      login.loading = true;
      try {
        login.stage = "正在获取安全挑战…";
        const challenge = await api("/api/auth/challenge");
        login.stage = "正在进行无痕人机验证…";
        const nonce = await solvePow(challenge.challenge_token, challenge.difficulty);
        login.stage = "正在验证身份…";
        const res = await api("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({
            username: login.username.trim(),
            password: login.password,
            totp: login.totp.trim(),
            challenge_token: challenge.challenge_token,
            nonce,
          }),
        });
        applyUser(res.user);
        login.password = "";
        login.totp = "";
        pwd.error = "";
        if (auth.must_change_password) {
          page.value = "forced";
        } else {
          page.value = "admin";
          await loadAll();
        }
      } catch (e) {
        if (e.code === "totp_required") {
          auth.totp_enabled = true;
          login.error = e.message;
        } else if (e.code === "invalid_totp") {
          login.error = e.message;
        } else if (e.code === "captcha_invalid") {
          login.error = e.message + "（将自动重新验证，请再次点击登录）";
        } else {
          login.error = e.message;
        }
      } finally {
        login.loading = false;
        login.stage = "";
      }
    }

    async function logout() {
      try {
        await api("/api/auth/logout", { method: "POST" });
      } catch (e) { /* 忽略登出错误 */ }
      resetAuthForGuest();
      page.value = "home";
      api("/api/auth/me").then((me) => {
        if (me && !me.authenticated) auth.totp_enabled = !!me.totp_enabled;
      }).catch(() => {});
    }

    /* ---------------- 修改密码 / 强制改密 ---------------- */
    async function submitPassword(forced) {
      if (pwd.saving) return;
      pwd.error = "";
      if (!pwd.current) { pwd.error = "请输入当前密码"; return; }
      if (pwd.next.length < 10) { pwd.error = "新密码长度至少 10 位"; return; }
      if (pwd.next !== pwd.confirm) { pwd.error = "两次输入的新密码不一致"; return; }
      if (pwd.next === pwd.current) { pwd.error = "新密码不能与当前密码相同"; return; }
      pwd.saving = true;
      try {
        const res = await api("/api/auth/password", {
          method: "POST",
          body: JSON.stringify({ current_password: pwd.current, new_password: pwd.next }),
        });
        applyUser(res.user);
        pwd.current = ""; pwd.next = ""; pwd.confirm = "";
        ElementPlus.ElMessage.success("密码已修改，其他登录会话已失效");
        if (forced) activeMenu.value = "dashboard";
        await loadAll();
      } catch (e) {
        if (e.code === "unauthorized") {
          resetAuthForGuest();
          page.value = "login";
          return;
        }
        pwd.error = e.message;
      } finally {
        pwd.saving = false;
      }
    }

    async function forceChange() {
      try {
        await ElementPlus.ElMessageBox.confirm(
          "开启后，当前会话及后续所有登录都必须先修改密码才能访问管理后台，确定继续？",
          "强制修改密码",
          { type: "warning", confirmButtonText: "确定", cancelButtonText: "取消" }
        );
      } catch (e) {
        return;
      }
      try {
        const res = await api("/api/auth/force-change", { method: "POST", body: JSON.stringify({ enabled: true }) });
        applyUser(res.user);
        pwd.current = ""; pwd.next = ""; pwd.confirm = ""; pwd.error = "";
        activeMenu.value = "dashboard";
        ElementPlus.ElMessage.warning("已开启强制改密，请设置新密码");
      } catch (e) {
        if (!handleAuthError(e)) ElementPlus.ElMessage.error(e.message);
      }
    }

    /* ---------------- 两步验证（TOTP） ---------------- */
    const totpSetup = ref(null);
    const totpSetupLoading = ref(false);
    const totpEnableCode = ref("");
    const totpEnableLoading = ref(false);
    const totpDisable = reactive({ password: "", code: "", loading: false });

    const totpQrSvg = computed(() => {
      const s = totpSetup.value;
      if (!s || typeof qrcode === "undefined") return "";
      try {
        const qr = qrcode(0, "M");
        qr.addData(s.otpauth_uri);
        qr.make();
        return qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
      } catch (e) {
        return "";
      }
    });

    async function startTOTPSetup() {
      totpSetupLoading.value = true;
      try {
        totpSetup.value = await api("/api/auth/totp/setup", { method: "POST", body: "{}" });
        totpEnableCode.value = "";
        auth.totp_pending = true;
      } catch (e) {
        if (!handleAuthError(e)) ElementPlus.ElMessage.error(e.message);
      } finally {
        totpSetupLoading.value = false;
      }
    }

    function cancelTOTPSetup() {
      totpSetup.value = null;
      totpEnableCode.value = "";
    }

    async function enableTOTP() {
      if (!totpEnableCode.value.trim()) {
        ElementPlus.ElMessage.warning("请输入验证器显示的 6 位动态码");
        return;
      }
      totpEnableLoading.value = true;
      try {
        const res = await api("/api/auth/totp/enable", {
          method: "POST",
          body: JSON.stringify({ code: totpEnableCode.value.trim() }),
        });
        applyUser(res.user);
        totpSetup.value = null;
        totpEnableCode.value = "";
        ElementPlus.ElMessage.success("两步验证已启用");
      } catch (e) {
        if (!handleAuthError(e)) ElementPlus.ElMessage.error(e.message);
      } finally {
        totpEnableLoading.value = false;
      }
    }

    async function disableTOTP() {
      if (!totpDisable.password || !totpDisable.code.trim()) {
        ElementPlus.ElMessage.warning("请输入当前密码和动态码");
        return;
      }
      totpDisable.loading = true;
      try {
        const res = await api("/api/auth/totp/disable", {
          method: "POST",
          body: JSON.stringify({ password: totpDisable.password, code: totpDisable.code.trim() }),
        });
        applyUser(res.user);
        totpDisable.password = "";
        totpDisable.code = "";
        ElementPlus.ElMessage.success("两步验证已关闭");
      } catch (e) {
        if (!handleAuthError(e)) ElementPlus.ElMessage.error(e.message);
      } finally {
        totpDisable.loading = false;
      }
    }

    /* ---------------- 公开激活码一览 ---------------- */
    const keys = ref([]);
    const keysLoading = ref(false);
    const keyQuery = ref("");
    const keyCategory = ref("全部");
    const keyCategories = ["全部", "Windows", "Windows Server", "Office"];
    const keyPage = ref(1);
    const keyPageSize = ref(15);

    async function loadKeys() {
      keysLoading.value = true;
      try {
        const res = await api("/api/keys");
        keys.value = (res && res.items) || [];
      } catch (e) {
        keys.value = [];
        ElementPlus.ElMessage.error("加载激活码失败：" + e.message);
      } finally {
        keysLoading.value = false;
      }
    }

    const filteredKeys = computed(() => {
      const q = keyQuery.value.trim().toLowerCase();
      const cat = keyCategory.value;
      const tokens = q ? q.split(/\s+/) : [];
      return keys.value.filter((k) => {
        if (cat !== "全部" && k.category !== cat) return false;
        if (!tokens.length) return true;
        const hay = [k.category, k.product, k.name, k.name_en || "", k.key].join(" ").toLowerCase();
        return tokens.every((t) => hay.includes(t));
      });
    });
    const pagedKeys = computed(() => filteredKeys.value.slice((keyPage.value - 1) * keyPageSize.value, keyPage.value * keyPageSize.value));

    watch([keyQuery, keyCategory], () => { keyPage.value = 1; });

    function catTagType(cat) {
      if (cat === "Windows") return "primary";
      if (cat === "Windows Server") return "warning";
      if (cat === "Office") return "success";
      return "info";
    }

    async function copyText(text, okMsg) {
      try {
        if (navigator.clipboard && window.isSecureContext) {
          await navigator.clipboard.writeText(text);
        } else {
          const ta = document.createElement("textarea");
          ta.value = text;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          document.body.removeChild(ta);
        }
        ElementPlus.ElMessage.success(okMsg || "已复制");
      } catch (e) {
        ElementPlus.ElMessage.error("复制失败，请手动选择复制");
      }
    }

    /* ---------------- 生命周期 ---------------- */
    let timer = null;
    onMounted(async () => {
      loadKeys();
      try {
        const me = await api("/api/auth/me");
        if (me && me.authenticated) {
          applyUser(me);
          if (!me.must_change_password) await loadAll();
        } else if (me) {
          auth.totp_enabled = !!me.totp_enabled;
        }
      } catch (e) { /* 忽略初始化错误 */ }
      timer = setInterval(() => {
        if (auth.authenticated && !auth.must_change_password) loadStatus();
      }, 5000);
    });
    onBeforeUnmount(() => timer && clearInterval(timer));

    return {
      page, auth, login, pwd, showAdmin,
      activeMenu, online, status, products,
      productFilter, productPage, productPageSize,
      clientPage, clientPageSize, activityPage, activityPageSize,
      saving, saveMsg, saveOk, clearing, form,
      menuTitle, recentActivity, filteredProducts, pagedProducts, pagedClients, pagedActivity,
      pct, fmtTime, fmtDuration, loadAll, saveConfig, clearStats, logout, openLogin,
      submitLogin, submitPassword, forceChange,
      totpSetup, totpSetupLoading, totpEnableCode, totpEnableLoading, totpDisable,
      totpQrSvg, startTOTPSetup, cancelTOTPSetup, enableTOTP, disableTOTP,
      keys, keysLoading, keyQuery, keyCategory, keyCategories, keyPage, keyPageSize,
      filteredKeys, pagedKeys, catTagType, copyText,
    };
  },
});

app.use(ElementPlus);
if (window.ElementPlusIconsVue) {
  for (const [name, comp] of Object.entries(ElementPlusIconsVue)) {
    app.component(name, comp);
  }
}
app.mount("#app");
