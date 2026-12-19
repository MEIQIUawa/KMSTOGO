"use strict";

const { createApp, ref, reactive, computed, onMounted, onBeforeUnmount } = Vue;

const template = `
<div class="app-shell">
  <el-container style="height:100%">
    <el-aside width="220px" class="aside">
      <div class="brand">
        <span class="logo">KMS</span>
        <span class="brand-name">KMS TO GO</span>
      </div>
      <div class="menu-caption">控制台</div>
      <el-menu :default-active="activeMenu" @select="activeMenu = $event">
        <el-menu-item index="dashboard"><el-icon><Odometer /></el-icon><span>概览</span></el-menu-item>
        <el-menu-item index="products"><el-icon><Goods /></el-icon><span>产品列表</span></el-menu-item>
        <el-menu-item index="clients"><el-icon><User /></el-icon><span>客户端</span></el-menu-item>
        <el-menu-item index="activity"><el-icon><List /></el-icon><span>活动日志</span></el-menu-item>
        <el-menu-item index="settings"><el-icon><Setting /></el-icon><span>服务器设置</span></el-menu-item>
      </el-menu>
      <div class="aside-footer">
        <div class="footer-line">KMS v4 / v5 / v6</div>
        <div class="footer-sub">兼容至 2022 产品</div>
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

        <!-- 设置 -->
        <div v-show="activeMenu === 'settings'">
          <el-card class="settings-card" shadow="never">
            <template #header><div class="panel-toolbar"><span class="title">服务器设置</span></div></template>
            <el-form :model="form" label-width="160px" label-position="left">
              <el-form-item label="KMS 监听地址"><el-input v-model="form.listen" placeholder=":1688" /></el-form-item>
              <el-form-item label="Web 监听地址"><el-input v-model="form.web_listen" placeholder=":8080" /></el-form-item>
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
        </div>
      </el-main>
    </el-container>
  </el-container>
</div>`;

const app = createApp({
  template,
  setup() {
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

    const form = reactive({
      listen: ":1688",
      web_listen: ":8080",
      randomization_level: 1,
      lcid: 0,
      host_build: 0,
      whitelisting_level: 0,
      check_client_time: false,
      vl_activation_interval: 120,
      vl_renewal_interval: 10080,
      hwid: "3a1c049600b60076",
    });

    const menuTitle = computed(() => ({
      dashboard: "概览",
      products: "产品列表",
      clients: "客户端",
      activity: "活动日志",
      settings: "服务器设置",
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
      s = Math.floor(s || 0);
      const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
      const parts = [];
      if (h) parts.push(h + " 小时");
      if (m) parts.push(m + " 分");
      parts.push(sec + " 秒");
      return parts.join(" ");
    };

    async function fetchJSON(url, opts) {
      const r = await fetch(url, opts);
      if (!r.ok) throw new Error((await r.text()) || r.statusText);
      return r.json();
    }

    async function loadStatus() {
      try {
        status.value = await fetchJSON("/api/status");
        online.value = true;
      } catch (e) {
        online.value = false;
      }
    }
    async function loadProducts() {
      products.value = await fetchJSON("/api/products");
    }
    async function loadConfig() {
      Object.assign(form, await fetchJSON("/api/config"));
    }
    async function loadAll() {
      await Promise.allSettled([loadStatus(), loadProducts(), loadConfig()]);
    }

    async function saveConfig() {
      saving.value = true;
      saveMsg.value = "";
      try {
        await fetchJSON("/api/config", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(form),
        });
        saveOk.value = true;
        saveMsg.value = "已保存并应用（监听地址变更需重启生效）";
      } catch (e) {
        saveOk.value = false;
        saveMsg.value = "保存失败：" + e.message;
      } finally {
        saving.value = false;
      }
    }

    let timer = null;
    onMounted(() => {
      loadAll();
      timer = setInterval(loadStatus, 5000);
    });
    onBeforeUnmount(() => timer && clearInterval(timer));

    return {
      activeMenu, online, status, products,
      productFilter, productPage, productPageSize,
      clientPage, clientPageSize, activityPage, activityPageSize,
      saving, saveMsg, saveOk, form,
      menuTitle, recentActivity, filteredProducts, pagedProducts, pagedClients, pagedActivity,
      pct, fmtTime, fmtDuration, saveConfig, loadAll,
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
