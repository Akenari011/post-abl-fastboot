<script setup>
import {
  MiuixCard,
  MiuixArrowPreference,
  MiuixButton,
  MiuixDivider,
  MiuixSmallTitle,
  MiuixText
} from "miuix-vue";

const props = defineProps({
  snap: { type: Object, required: true },
  bridge: { type: Object, required: true }
});

const t = (k, p) => {
  void props.snap.i18nSeq;
  return props.bridge.t(k, p);
};
const cleanTitle = (s) => String(s || "").replace(/^\s*\d+\.\s*/, "");
</script>

<template>
  <div class="pabl-page-enter">
    <MiuixSmallTitle class="pabl-small-title" :text="cleanTitle(t('sec5.title'))" />
    <MiuixCard class="pabl-card-gap">
      <div class="pabl-card-pad" style="display:flex;flex-direction:column;gap:10px;">
        <div>
          <MiuixButton type="primary" class="pabl-btn-compact" @click="bridge.refreshStatus()">
            {{ t("sec5.refreshStatusBtn") }}
          </MiuixButton>
        </div>
        <pre class="pabl-pre">{{ snap.logs.status || t("sec5.statusPlaceholder") }}</pre>
      </div>
    </MiuixCard>

    <MiuixCard class="pabl-card-gap">
      <MiuixArrowPreference
        :title="t('footer.openLicenseBtn')"
        :summary="t('footer.licenseSummary')"
        @click="bridge.openLicenseNoticeModal(false)"
      />
      <MiuixDivider />
      <MiuixArrowPreference
        :title="t('theme.label').replace(/[:：]\s*$/, '')"
        :summary="t('theme.console')"
        @click="bridge.setUiTheme('console')"
      />
    </MiuixCard>
  </div>
</template>
