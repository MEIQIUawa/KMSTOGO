"use strict";

const { createApp, ref, computed, watch, onMounted } = Vue;

const template = `
<div id="shell">
  <div class="public-shell">
    <header class="pub-header">
      <div class="pub-header-inner">
        <div class="brand">
          <img class="logo-mark" src="/logo.svg" width="32" height="32" alt="KMS TO GO" />
          <span class="brand-name">KMS TO GO</span>
          <span class="brand-sub">KMS 激活服务</span>
        </div>
        <el-button type="primary" size="small" @click="goAdmin">
          <el-icon style="margin-right:4px"><Lock /></el-icon>操作员登录
        </el-button>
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
    async function api(url, opts = {}) {
      const r = await fetch(url, Object.assign({ credentials: "same-origin" }, opts));
      const text = await r.text();
      let data = null;
      try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
      if (!r.ok) {
        const err = new Error((data && data.error) || text || r.statusText);
        err.code = data && data.code;
        err.status = r.status;
        throw err;
      }
      return data;
    }

    function goAdmin() {
      window.location.href = "/admin";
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

    onMounted(() => { loadKeys(); });

    return {
      keys, keysLoading, keyQuery, keyCategory, keyCategories, keyPage, keyPageSize,
      filteredKeys, pagedKeys, catTagType, copyText, goAdmin,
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
