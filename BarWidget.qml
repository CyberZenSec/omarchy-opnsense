import QtQuick
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui

BarWidget {
  id: root
  moduleName: "cyberzensec.opnsense"

  // Live state, also settable via `omarchy agent look plugin --set`.
  property bool configured: false
  property bool reachable: false
  property bool loading: false
  property bool popupOpen: false
  property string host: ""
  property string wanIp: ""
  property real wanRxBps: -1
  property real wanTxBps: -1
  property string openUrl: ""
  property string uptime: ""
  property real cpuPct: -1
  property real memPct: -1
  property var gateways: []
  property int ifacesUp: 0
  property int ifacesTotal: 0
  property int devices: -1
  property int rules: -1
  property int states: -1
  property int statesLimit: -1
  property string firmwareVersion: ""
  property string firmwareLatest: ""
  property var logLines: []
  property int logBlocked: 0
  property int logPassed: 0
  property string errorText: ""

  // Previous sample for WAN throughput and change alerts.
  property real lastRx: -1
  property real lastTx: -1
  property real lastSampleMs: 0
  property string lastWanIp: ""
  property bool lastGwDown: false
  property bool sawStatus: false

  // Auto-retry with backoff when a refresh fails (firewall booting, VPN not
  // up yet, transient timeout). Cleared on the first successful response.
  property bool retryPending: false
  property int retryDelay: 15

  // Optional periodic refresh, off by default (minutes, 0 = disabled).
  readonly property int refreshMinutes: {
    var v = Number(root.setting("refreshMinutes", 0))
    return isFinite(v) && v >= 0 && v <= 1440 ? Math.floor(v) : 0
  }

  // Optional notifications when a gateway drops or the public IP changes.
  readonly property bool notifyChanges: root.setting("notifyChanges", false) === true

  // Icon-only label works on both horizontal and vertical bars; the popup
  // narrows slightly on vertical bars (root.vertical / root.barSize / root.fixedEdge).
  readonly property bool compactBar: root.vertical || root.barSize < Style.bar.sizeHorizontal

  readonly property string scriptPath: {
    var url = String(Qt.resolvedUrl("scripts/opnsense.py"))
    return url.indexOf("file://") === 0 ? url.slice(7) : url
  }

  function anyGatewayDown(list) {
    for (var i = 0; i < list.length; i++) {
      var s = String(list[i] && list[i].status || "").toLowerCase()
      if (s !== "up" && s !== "online" && s !== "none" && s !== "") return true
    }
    return false
  }

  readonly property bool gatewayDown: anyGatewayDown(gateways)

  readonly property string barLabel: {
    if (!configured) return "\u{F0499}"
    if (!reachable) return "\u{F099E}"
    if (gatewayDown) return "\u{F0ECD}"
    return "\u{F0CC8}"
  }

  readonly property string tipText: {
    if (!configured) return strings.t("tooltip.unconfigured")
    if (loading) return strings.t("tooltip.loading")
    if (!reachable) return strings.t("tooltip.offline")
    if (gatewayDown) return strings.t("tooltip.down")
    return strings.t("tooltip.up")
  }

  function close() {
    popupOpen = false
  }

  // Only plain characters reach the shell command line for notifications.
  function safeNotify(raw, maxLen) {
    var s = String(raw || "").replace(/[^A-Za-z0-9 .:_\/+\-()]/g, " ").replace(/\s+/g, " ").trim()
    return s.slice(0, maxLen)
  }

  function notify(title, body) {
    var t = safeNotify(title, 60)
    var b = safeNotify(body, 140)
    if (t === "" || b === "" || !root.bar) return
    root.bar.run("omarchy-notification-send '" + t + "' '" + b + "'")
  }

  function formatRate(bps) {
    if (bps < 0) return "—"
    if (bps >= 1000000000) return strings.t("rate.gb").arg(Commons.I18n.formatNumber(bps / 1000000000, 1))
    if (bps >= 1000000) return strings.t("rate.mb").arg(Commons.I18n.formatNumber(bps / 1000000, 1))
    if (bps >= 1000) return strings.t("rate.kb").arg(Commons.I18n.formatNumber(bps / 1000, 0))
    return strings.t("rate.b").arg(Commons.I18n.formatNumber(Math.round(bps), 0))
  }

  function clean(raw, maxLen) {
    var s = String(raw === null || raw === undefined ? "" : raw)
    s = s.replace(/[\u0000-\u001f<>]+/g, " ").replace(/\s+/g, " ").trim()
    if (s.length > maxLen) s = s.slice(0, maxLen)
    return s
  }

  function clampNumber(val, lo, hi, fallback) {
    var n = Number(val)
    if (!isFinite(n) || n < lo || n > hi) return fallback
    return n
  }

  function applyStatus(raw) {
    if (!raw || raw.length > 200000) return
    var obj
    try {
      obj = JSON.parse(String(raw).trim())
    } catch (e) {
      return
    }
    if (!obj || typeof obj !== "object") return
    root.loading = false

    if (obj.error === "not_configured") {
      root.configured = false
      root.reachable = false
      root.errorText = ""
      root.retryPending = false
      return
    }
    root.configured = true

    if (obj.ok !== true) {
      root.reachable = false
      root.errorText = clean(obj.error || "unreachable", 80)
      root.retryPending = true
      return
    }

    root.reachable = true
    root.errorText = ""
    root.retryPending = false
    root.retryDelay = 15
    root.host = clean(obj.host || "", 48)
    root.wanIp = clean(obj.wan_ip || "", 45)
    root.openUrl = String(obj.url || "")
    root.uptime = clean(obj.uptime || "", 48)
    root.cpuPct = clampNumber(obj.cpu_pct, -1, 100, -1)
    root.memPct = clampNumber(obj.mem_pct, -1, 100, -1)
    root.ifacesUp = clampNumber(obj.ifaces_up, 0, 9999, 0)
    root.ifacesTotal = clampNumber(obj.ifaces_total, 0, 9999, 0)
    root.devices = clampNumber(obj.devices, -1, 100000, -1)
    root.rules = clampNumber(obj.rules, -1, 100000, -1)
    root.states = clampNumber(obj.states, -1, 10000000, -1)
    root.statesLimit = clampNumber(obj.states_limit, -1, 100000000, -1)
    root.firmwareVersion = clean(obj.firmware_version || "", 24)
    root.firmwareLatest = clean(obj.firmware_latest || "", 24)

    var rx = clampNumber(obj.wan_rx, -1, 1e15, -1)
    var tx = clampNumber(obj.wan_tx, -1, 1e15, -1)
    var nowMs = Date.now()
    if (rx >= 0 && tx >= 0 && root.lastRx >= 0 && root.lastTx >= 0 && root.lastSampleMs > 0) {
      var dt = (nowMs - root.lastSampleMs) / 1000
      if (dt > 0.5) {
        var drx = rx - root.lastRx
        var dtx = tx - root.lastTx
        if (drx >= 0) root.wanRxBps = drx / dt
        if (dtx >= 0) root.wanTxBps = dtx / dt
      }
    }
    if (rx >= 0) root.lastRx = rx
    if (tx >= 0) root.lastTx = tx
    if (rx >= 0 || tx >= 0) root.lastSampleMs = nowMs

    var list = []
    if (Array.isArray(obj.gateways)) {
      for (var i = 0; i < obj.gateways.length && i < 12; i++) {
        var g = obj.gateways[i]
        if (!g || typeof g !== "object") continue
        var d = clean(g.delay, 16)
        var l = clean(g.loss, 16)
        if (d === "~" || d === "-") d = ""
        if (l === "~" || l === "-") l = ""
        list.push({
          name: clean(g.name, 40),
          status: clean(g.status, 12).toLowerCase(),
          delay: d,
          loss: l
        })
      }
    }
    root.gateways = list

    var down = anyGatewayDown(list)
    if (root.notifyChanges && root.sawStatus) {
      if (down && !root.lastGwDown) {
        notify(strings.t("notify.gatewayDownTitle"), strings.t("notify.gatewayDownBody").arg(root.host))
      }
      if (root.lastWanIp !== "" && root.wanIp !== "" && root.wanIp !== root.lastWanIp) {
        notify(strings.t("notify.ipChangedTitle"), strings.t("notify.ipChangedBody").arg(root.wanIp))
      }
    }
    root.lastGwDown = down
    root.lastWanIp = root.wanIp
    root.sawStatus = true
  }

  function applyLog(raw) {
    if (!raw || raw.length > 100000) return
    var obj
    try {
      obj = JSON.parse(String(raw).trim())
    } catch (e) {
      return
    }
    if (!obj || typeof obj !== "object" || obj.ok !== true || !Array.isArray(obj.lines)) return
    var out = []
    for (var i = 0; i < obj.lines.length && i < 8; i++) {
      var l = obj.lines[i]
      if (!l || typeof l !== "object") continue
      out.push({
        action: clean(l.action, 12).toLowerCase(),
        iface: clean(l.iface, 16),
        src: clean(l.src, 48),
        dst: clean(l.dst, 48),
        port: clean(l.port, 8),
        label: clean(l.label, 48)
      })
    }
    root.logLines = out
    root.logBlocked = clampNumber(obj.blocked, 0, 1000, 0)
    root.logPassed = clampNumber(obj.passed, 0, 1000, 0)
  }

  function refresh() {
    if (statusProc.running) return
    root.loading = true
    statusProc.running = true
  }

  function refreshLog() {
    if (logProc.running) return
    logProc.running = true
  }

  function openFirewall() {
    if (root.openUrl.indexOf("https://") === 0) Qt.openUrlExternally(root.openUrl)
  }

  function copyIp() {
    var ip = String(root.wanIp || "").replace(/[^0-9a-fA-F:.]/g, "")
    if (ip === "" || !root.bar) return
    root.bar.run("printf %s '" + ip + "' | wl-copy")
  }

  function fmtPct(val) {
    if (val < 0) return "—"
    return strings.t("percent").arg(Commons.I18n.formatNumber(val, 0))
  }

  function statusLabel(status) {
    if (status === "up" || status === "online") return strings.t("gateway.up")
    if (status === "down" || status === "offline") return strings.t("gateway.down")
    if (status === "none" || status === "") return strings.t("gateway.none")
    return strings.t("gateway.unknown")
  }

  onPopupOpenChanged: {
    if (popupOpen) {
      refresh()
      refreshLog()
    }
  }

  Component.onCompleted: refresh()

  // Optional periodic refresh while the widget sits idle (off by default).
  Timer {
    interval: root.refreshMinutes * 60000
    repeat: true
    running: root.refreshMinutes > 0 && root.visible
    onTriggered: root.refresh()
  }

  // While the popup is open, keep WAN traffic and log counts live. Stops
  // completely when the popup closes, so the idle bar spawns nothing.
  property int popupTick: 0
  Timer {
    interval: 3000
    repeat: true
    running: root.popupOpen
    onTriggered: {
      root.popupTick = root.popupTick + 1
      root.refresh()
      if (root.popupTick % 2 === 0) root.refreshLog()
    }
  }

  // If a refresh fails (for example the firewall is still booting or the VPN
  // is not up yet), retry with 15 -> 30 -> 60 s backoff while the bar is
  // visible and the popup is closed. Stops on the first good response.
  Timer {
    interval: root.retryDelay * 1000
    repeat: true
    running: root.retryPending && root.visible && !root.popupOpen
    onTriggered: {
      if (root.retryDelay < 60) root.retryDelay = Math.min(60, root.retryDelay * 2)
      root.refresh()
    }
  }

  Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n")
  }

  Process {
    id: statusProc
    running: false
    command: ["python3", root.scriptPath, "status"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.applyStatus(text)
    }
    onExited: function(exitCode) {
      if (root.loading) root.loading = false
    }
  }

  Process {
    id: logProc
    running: false
    command: ["python3", root.scriptPath, "log"]
    stdout: StdioCollector {
      waitForEnd: true
      onStreamFinished: root.applyLog(text)
    }
  }

  // Kill a stuck helper so a slow firewall cannot block later refreshes.
  Timer {
    interval: 15000
    repeat: false
    running: statusProc.running
    onTriggered: {
      if (statusProc.running) statusProc.running = false
      root.loading = false
      root.errorText = strings.t("timeout")
      root.retryPending = true
    }
  }

  Timer {
    interval: 10000
    repeat: false
    running: logProc.running
    onTriggered: if (logProc.running) logProc.running = false
  }

  visible: true
  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  WidgetButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: root.barLabel
    tooltipText: root.popupOpen ? "" : root.tipText
    dimmed: !root.configured || !root.reachable
    active: root.configured && root.reachable && root.gatewayDown
    activeColor: root.bar ? root.bar.urgent : Commons.Color.urgent
    onPressed: function(mouseButton) {
      if (mouseButton === Qt.RightButton) root.refresh()
      else root.popupOpen = !root.popupOpen
    }
  }

  PopupCard {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    contentWidth: popup.fittedContentWidth(Style.space(root.compactBar ? 280 : 300))
    contentHeight: popup.fittedContentHeight(column.implicitHeight)

    Column {
      id: column
      width: parent.width
      spacing: Style.spacing.lg

      // Header
      Item {
        width: parent.width
        height: Math.max(headerLeft.implicitHeight, headerHost.implicitHeight)

        Row {
          id: headerLeft
          anchors.left: parent.left
          anchors.verticalCenter: parent.verticalCenter
          spacing: Style.spacing.md

          Text {
            textFormat: Text.PlainText
            anchors.verticalCenter: parent.verticalCenter
            text: root.barLabel
            color: !root.configured ? Util.alpha(Commons.Color.popups.text, 0.5)
              : (!root.reachable ? Commons.Color.urgent
              : (root.gatewayDown ? Commons.Color.warning : Commons.Color.accent))
            font.family: Style.font.family
            font.pixelSize: Style.font.icon
          }

          Text {
            textFormat: Text.PlainText
            anchors.verticalCenter: parent.verticalCenter
            text: strings.t("title")
            color: Commons.Color.popups.text
            font.family: Style.font.family
            font.pixelSize: Style.font.subtitle
            font.bold: true
          }
        }

        Text {
          id: headerHost
          textFormat: Text.PlainText
          anchors.right: parent.right
          anchors.verticalCenter: parent.verticalCenter
          text: root.host
          color: Util.alpha(Commons.Color.popups.text, 0.6)
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }
      }

      // Not configured
      Column {
        width: parent.width
        spacing: Style.spacing.xs
        visible: !root.configured

        Text {
          textFormat: Text.PlainText
          width: parent.width
          wrapMode: Text.Wrap
          text: strings.t("setupHint")
          color: Util.alpha(Commons.Color.popups.text, 0.8)
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }
      }

      // Offline / error
      Column {
        width: parent.width
        spacing: Style.spacing.xs
        visible: root.configured && !root.reachable

        Text {
          textFormat: Text.PlainText
          width: parent.width
          wrapMode: Text.Wrap
          text: strings.t("offline")
          color: Commons.Color.urgent
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }

        Text {
          textFormat: Text.PlainText
          width: parent.width
          wrapMode: Text.Wrap
          visible: root.errorText !== ""
          text: strings.t("errorWith").arg(root.errorText)
          color: Util.alpha(Commons.Color.popups.text, 0.6)
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }
      }

      // Metrics
      Column {
        width: parent.width
        spacing: Style.spacing.xs
        visible: root.configured && root.reachable

        Repeater {
          model: [
            { label: strings.t("publicIp"), value: root.wanIp, show: root.wanIp !== "" },
            { label: strings.t("wanTraffic"), value: strings.t("trafficValue").arg(root.formatRate(root.wanRxBps)).arg(root.formatRate(root.wanTxBps)), show: root.wanRxBps >= 0 || root.wanTxBps >= 0 },
            { label: strings.t("uptime"), value: root.uptime !== "" ? root.uptime : "—", show: root.uptime !== "" },
            { label: strings.t("cpu"), value: root.fmtPct(root.cpuPct), show: root.cpuPct >= 0 },
            { label: strings.t("memory"), value: root.fmtPct(root.memPct), show: root.memPct >= 0 },
            { label: strings.t("interfaces"), value: strings.t("interfacesValue").arg(root.ifacesUp).arg(root.ifacesTotal), show: root.ifacesTotal > 0 },
            { label: strings.t("devices"), value: String(root.devices), show: root.devices >= 0 },
            { label: strings.t("rules"), value: String(root.rules), show: root.rules >= 0 },
            { label: strings.t("states"), value: root.states >= 0 ? (root.statesLimit >= 0 ? strings.t("statesValue").arg(Commons.I18n.formatNumber(root.states, 0)).arg(Commons.I18n.formatNumber(root.statesLimit, 0)) : Commons.I18n.formatNumber(root.states, 0)) : "—", show: root.states >= 0 },
            { label: strings.t("firmware"), value: root.firmwareLatest !== "" && root.firmwareLatest !== root.firmwareVersion ? strings.t("firmwareUpdate").arg(root.firmwareVersion).arg(root.firmwareLatest) : root.firmwareVersion, show: root.firmwareVersion !== "", warn: root.firmwareLatest !== "" && root.firmwareLatest !== root.firmwareVersion }
          ]
          delegate: Item {
            required property var modelData
            visible: modelData.show
            width: parent.width
            height: visible ? Math.max(rowLabel.implicitHeight, rowValue.implicitHeight) : 0

            Text {
              id: rowLabel
              textFormat: Text.PlainText
              anchors.left: parent.left
              anchors.verticalCenter: parent.verticalCenter
              text: modelData.label
              color: Util.alpha(Commons.Color.popups.text, 0.65)
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
            }

            Text {
              id: rowValue
              textFormat: Text.PlainText
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              text: modelData.value
              color: modelData.warn ? Commons.Color.warning : Commons.Color.popups.text
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
              font.bold: true
            }
          }
        }
      }

      // Gateways
      Column {
        width: parent.width
        spacing: Style.spacing.xs
        visible: root.configured && root.reachable && root.gateways.length > 0

        Rectangle {
          width: parent.width
          height: Style.spacing.hairline
          color: Util.alpha(Commons.Color.popups.text, 0.12)
        }

        Text {
          textFormat: Text.PlainText
          text: strings.t("gateways")
          color: Util.alpha(Commons.Color.popups.text, 0.65)
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
          font.bold: true
        }

        Repeater {
          model: root.gateways
          delegate: Item {
            required property var modelData
            readonly property bool gwUp: modelData.status === "up" || modelData.status === "online"
            width: parent.width
            height: Math.max(gwName.implicitHeight, gwStatus.implicitHeight)

            Text {
              id: gwName
              textFormat: Text.PlainText
              anchors.left: parent.left
              anchors.right: gwStatus.left
              anchors.rightMargin: Style.spacing.md
              anchors.verticalCenter: parent.verticalCenter
              elide: Text.ElideRight
              text: modelData.name
              color: Util.alpha(Commons.Color.popups.text, 0.85)
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
            }

            Text {
              id: gwStatus
              textFormat: Text.PlainText
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              text: {
                var label = root.statusLabel(modelData.status)
                var parts = []
                if (modelData.delay !== "") parts.push(modelData.delay)
                if (modelData.loss !== "") parts.push(strings.t("loss").arg(modelData.loss))
                return parts.length > 0 ? label + " · " + parts.join(" · ") : label
              }
              color: gwUp ? Commons.Color.accent : Commons.Color.urgent
              font.family: Style.font.family
              font.pixelSize: Style.font.bodySmall
              font.bold: !gwUp
            }
          }
        }
      }

      // Recent firewall log
      Column {
        width: parent.width
        spacing: Style.spacing.xs
        visible: root.configured && root.reachable

        Rectangle {
          width: parent.width
          height: Style.spacing.hairline
          color: Util.alpha(Commons.Color.popups.text, 0.12)
        }

        Item {
          width: parent.width
          height: Math.max(logTitle.implicitHeight, logCounts.implicitHeight)

          Text {
            id: logTitle
            textFormat: Text.PlainText
            anchors.left: parent.left
            anchors.verticalCenter: parent.verticalCenter
            text: strings.t("recentLog")
            color: Util.alpha(Commons.Color.popups.text, 0.65)
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
            font.bold: true
          }

          Text {
            id: logCounts
            textFormat: Text.PlainText
            anchors.right: parent.right
            anchors.verticalCenter: parent.verticalCenter
            visible: root.logBlocked + root.logPassed > 0
            text: strings.t("logCounts").arg(root.logBlocked).arg(root.logPassed)
            color: Util.alpha(Commons.Color.popups.text, 0.55)
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }
        }

        Text {
          textFormat: Text.PlainText
          visible: root.logLines.length === 0
          text: strings.t("noLog")
          color: Util.alpha(Commons.Color.popups.text, 0.5)
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }

        Repeater {
          model: root.logLines
          delegate: Text {
            required property var modelData
            textFormat: Text.PlainText
            width: parent.width
            elide: Text.ElideRight
            text: {
              var act = modelData.action === "" ? "?" : modelData.action
              var port = modelData.port !== "" ? ":" + modelData.port : ""
              var lbl = modelData.label !== "" ? " " + modelData.label : ""
              return act + " " + modelData.src + " → " + modelData.dst + port + lbl
            }
            color: modelData.action === "block" || modelData.action === "reject"
              ? Commons.Color.warning
              : Util.alpha(Commons.Color.popups.text, 0.75)
            font.family: Style.font.family
            font.pixelSize: Style.font.bodySmall
          }
        }
      }

      // Actions
      Row {
        width: parent.width
        spacing: Style.spacing.sm
        visible: root.configured && root.reachable

        Button {
          text: strings.t("refresh")
          bordered: true
          focusable: true
          fontSize: Style.font.bodySmall
          onClicked: {
            root.refresh()
            root.refreshLog()
          }
        }

        Button {
          text: strings.t("copyIp")
          bordered: true
          focusable: true
          fontSize: Style.font.bodySmall
          visible: root.wanIp !== ""
          onClicked: root.copyIp()
        }

        Button {
          text: strings.t("open")
          bordered: true
          focusable: true
          fontSize: Style.font.bodySmall
          onClicked: root.openFirewall()
        }
      }
    }
  }
}
