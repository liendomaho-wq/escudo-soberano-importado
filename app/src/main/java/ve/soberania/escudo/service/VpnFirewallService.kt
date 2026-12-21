package ve.soberania.escudo.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withTimeoutOrNull
import ve.soberania.escudo.EscudoSoberanoApp
import ve.soberania.escudo.MainActivity
import ve.soberania.escudo.R
import ve.soberania.escudo.data.local.DnsLogEntity
import ve.soberania.escudo.domain.HostsListParser
import ve.soberania.escudo.domain.context.ContextProfileState
import ve.soberania.escudo.domain.context.DnsPolicyDecision
import ve.soberania.escudo.domain.model.FirewallStatus
import ve.soberania.escudo.domain.model.SecurityProfile
import ve.soberania.escudo.service.dns.DnsPacketParser
import ve.soberania.escudo.service.dns.ParsedDnsQuery
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class VpnFirewallService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val writeMutex = Mutex()
    private val forwardSemaphore = Semaphore(MAX_CONCURRENT_DNS_QUERIES)
    private val logInsertCounter = AtomicInteger(0)

    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null

    @Volatile
    private var packetLoopJob: Job? = null

    @Volatile
    private var profileObserverJob: Job? = null

    @Volatile
    private var killSwitchActive: Boolean = false

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == ACTION_STOP_FIREWALL) {
            FirewallRuntimeStore.setProtectionEnabled(this, false)
            stopFirewallInternal()
            return START_NOT_STICKY
        }

        val shouldStart = action == ACTION_START_FIREWALL ||
            action == ACTION_RELOAD_FIREWALL ||
            action == SERVICE_INTERFACE ||
            action.isNullOrBlank() ||
            FirewallRuntimeStore.isProtectionEnabled(this)

        if (!shouldStart) {
            return START_NOT_STICKY
        }

        val extraDns = intent?.getStringExtra(EXTRA_UPSTREAM_DNS)
        if (!extraDns.isNullOrBlank() && HostsListParser.isValidIpv4Address(extraDns)) {
            activeUpstreamDns.set(extraDns.trim())
        }
        FirewallRuntimeStore.setProtectionEnabled(this, true)
        val app = applicationContext as EscudoSoberanoApp
        val contextManager = app.container.contextManager
        // Espera breve para confirmar el perfil real guardado en disco antes de abrir el túnel;
        // si aún estuviera cargando, evaluateDnsQuery aplica bloqueo preventivo (Aislamiento Total).
        runBlocking(Dispatchers.IO) {
            withTimeoutOrNull(PROFILE_LOAD_WAIT_MS) {
                contextManager.awaitLoadedProfile()
            }
            runCatching { app.container.defaultBlocklistSeeder.seedIfNeeded() }
        }
        startForegroundWithStatus()
        observeActiveProfileUpdates()
        startTunnelAndPacketLoop()
        return START_STICKY
    }

    override fun onRevoke() {
        _firewallStatus.value = FirewallStatus.REVOKED
        closeTunnelResources()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        closeTunnelResources()
        profileObserverJob?.cancel()
        serviceScope.cancel()
        _firewallStatus.value = FirewallStatus.STANDBY
        super.onDestroy()
    }

    private fun observeActiveProfileUpdates() {
        profileObserverJob?.cancel()
        val contextManager = (applicationContext as EscudoSoberanoApp).container.contextManager
        profileObserverJob = serviceScope.launch {
            contextManager.profileState.collect { state ->
                if (_firewallStatus.value == FirewallStatus.ACTIVE && state is ContextProfileState.Ready) {
                    val manager = getSystemService(NotificationManager::class.java)
                    manager?.notify(NOTIFICATION_ID, buildStatusNotification(state.profile))
                }
            }
        }
    }

    private fun startTunnelAndPacketLoop() {
        closeTunnelResources()

        val blockedApps = (applicationContext as EscudoSoberanoApp)
            .container.perAppFirewallStore.blockedPackages()
            .filter { packageName ->
                runCatching { packageManager.getApplicationInfo(packageName, 0) }.isSuccess
            }

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(VPN_MTU)
            .addAddress(VPN_TUN_ADDRESS, 32)
            .setBlocking(true)

        val allowedBlockedApps = blockedApps.filter { packageName ->
            runCatching { builder.addAllowedApplication(packageName) }.isSuccess
        }
        // addAllowedApplication no se puede deshacer: si ninguna app bloqueada
        // pudo entrar al túnel, no activamos el corte para no dejar el VPN a medias.
        killSwitchActive = allowedBlockedApps.isNotEmpty()
        if (killSwitchActive) {
            // Solo las apps bloqueadas entran al túnel; su tráfico se descarta.
            // El resto de apps queda fuera del VPN y sigue con Internet normal.
            builder.addRoute("0.0.0.0", 0)
        } else {
            builder.addRoute(VPN_DNS_ROUTE, 32)
                .addDnsServer(VPN_DNS_ROUTE)
        }

        val established = runCatching { builder.establish() }.getOrNull()
        if (established == null) {
            _firewallStatus.value = FirewallStatus.REVOKED
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        tunInterface = established
        _firewallStatus.value = FirewallStatus.ACTIVE

        packetLoopJob = serviceScope.launch {
            runPacketInterceptionLoop(established)
        }
    }

    private suspend fun runPacketInterceptionLoop(pfd: ParcelFileDescriptor) {
        val inputStream = FileInputStream(pfd.fileDescriptor)
        val outputStream = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(PACKET_BUFFER_SIZE)

        try {
            while (serviceScope.isActive && tunInterface === pfd) {
                val bytesRead = inputStream.read(buffer)
                if (bytesRead < 0) break
                if (bytesRead == 0) continue

                if (killSwitchActive) {
                    // Descarta todo el tráfico de las apps en el cortafuegos por app.
                    continue
                }

                val query = DnsPacketParser.parseIpv4UdpDns(buffer, bytesRead) ?: continue

                serviceScope.launch {
                    forwardSemaphore.withPermit {
                        handleDnsQuery(query, outputStream)
                    }
                }
            }
        } catch (_: IOException) {
            // Expected when TUN file descriptor is closed during service shutdown or revocation
        } catch (_: IllegalStateException) {
            // Expected if stream is closed concurrently
        }
    }

    private suspend fun handleDnsQuery(
        query: ParsedDnsQuery,
        outputStream: FileOutputStream
    ) {
        val appContainer = (applicationContext as EscudoSoberanoApp).container
        val logDao = appContainer.database.dnsLogDao()
        val currentUpstream = activeUpstreamDns.get()
        val decision = appContainer.contextManager.evaluateDnsQuery(query.domain)

        if (!decision.allowed) {
            val nxPacket = DnsPacketParser.buildNxDomainResponse(query)
            writePacketSafely(outputStream, nxPacket)
            recordDnsLog(
                logDao = logDao,
                query = query,
                action = DnsLogEntity.ACTION_BLOCKED,
                upstream = LOCAL_BLOCK_LABEL,
                decision = decision
            )
            return
        }

        val upstreamBytes = forwardQueryOverProtectedSocket(query.dnsPayload, currentUpstream)
        if (upstreamBytes != null) {
            val responsePacket = DnsPacketParser.buildUpstreamResponsePacket(query, upstreamBytes)
            writePacketSafely(outputStream, responsePacket)
            recordDnsLog(
                logDao = logDao,
                query = query,
                action = DnsLogEntity.ACTION_ALLOWED,
                upstream = currentUpstream,
                decision = decision
            )
        } else {
            val servFailPacket = DnsPacketParser.buildServFailResponse(query)
            writePacketSafely(outputStream, servFailPacket)
            recordDnsLog(
                logDao = logDao,
                query = query,
                action = DnsLogEntity.ACTION_TIMEOUT,
                upstream = currentUpstream,
                decision = decision
            )
        }
    }

    private fun forwardQueryOverProtectedSocket(
        dnsPayload: ByteArray,
        upstreamIp: String
    ): ByteArray? {
        val ipBytes = HostsListParser.parseIpv4Bytes(upstreamIp) ?: return null
        var socket: DatagramSocket? = null

        return try {
            socket = DatagramSocket()
            if (!protect(socket)) {
                return null
            }
            socket.soTimeout = UPSTREAM_TIMEOUT_MS

            val targetAddress = InetAddress.getByAddress(ipBytes)
            val requestPacket = DatagramPacket(dnsPayload, dnsPayload.size, targetAddress, DNS_PORT)
            socket.send(requestPacket)

            val responseBuffer = ByteArray(DNS_MAX_UDP_PAYLOAD)
            val responsePacket = DatagramPacket(responseBuffer, responseBuffer.size)
            socket.receive(responsePacket)

            responseBuffer.copyOf(responsePacket.length)
        } catch (_: SocketTimeoutException) {
            null
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        } finally {
            runCatching { socket?.close() }
        }
    }

    private suspend fun writePacketSafely(
        outputStream: FileOutputStream,
        packet: ByteArray
    ) {
        writeMutex.withLock {
            runCatching {
                outputStream.write(packet)
            }
        }
    }

    private suspend fun recordDnsLog(
        logDao: ve.soberania.escudo.data.local.DnsLogDao,
        query: ParsedDnsQuery,
        action: String,
        upstream: String,
        decision: DnsPolicyDecision
    ) {
        runCatching {
            logDao.insertLog(
                DnsLogEntity(
                    domain = query.domain,
                    queryType = query.queryTypeName,
                    action = action,
                    upstreamDns = upstream,
                    activeProfile = decision.profile.codeName,
                    threatCategory = decision.threatCategory,
                    severity = decision.severity
                )
            )
            if (logInsertCounter.incrementAndGet() % LOG_PRUNE_INTERVAL == 0) {
                logDao.pruneOldLogs(MAX_STORED_LOGS)
            }
        }
    }

    private fun stopFirewallInternal() {
        profileObserverJob?.cancel()
        profileObserverJob = null
        closeTunnelResources()
        _firewallStatus.value = FirewallStatus.STANDBY
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun closeTunnelResources() {
        packetLoopJob?.cancel()
        packetLoopJob = null
        val pfd = tunInterface
        tunInterface = null
        runCatching { pfd?.close() }
    }

    private fun startForegroundWithStatus() {
        val state = (applicationContext as EscudoSoberanoApp)
            .container.contextManager.profileState.value
        val currentProfile = (state as? ContextProfileState.Ready)?.profile
            ?: SecurityProfile.TOTAL_ISOLATION
        val notification = buildStatusNotification(currentProfile)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun ensureNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val existing = manager.getNotificationChannel(CHANNEL_ID)
        if (existing == null) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_notification_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.vpn_notification_channel_desc)
                setShowBadge(false)
            }
            manager.createNotificationChannel(channel)
        }
    }

    private fun buildStatusNotification(profile: SecurityProfile): Notification {
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle("${getString(R.string.app_name)} • ${profile.displayName}")
            .setContentText(getString(R.string.vpn_notification_active_text, activeUpstreamDns.get()))
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(pendingIntent)
            .build()
    }

    companion object {
        const val ACTION_START_FIREWALL = "ve.soberania.escudo.action.START_FIREWALL"
        const val ACTION_STOP_FIREWALL = "ve.soberania.escudo.action.STOP_FIREWALL"
        const val ACTION_RELOAD_FIREWALL = "ve.soberania.escudo.action.RELOAD_FIREWALL"
        const val EXTRA_UPSTREAM_DNS = "ve.soberania.escudo.extra.UPSTREAM_DNS"

        const val VPN_TUN_ADDRESS = "10.0.0.2"
        const val VPN_DNS_ROUTE = "10.0.0.1"

        private const val VPN_MTU = 1500
        private const val PACKET_BUFFER_SIZE = 32767
        private const val DNS_MAX_UDP_PAYLOAD = 4096
        private const val DNS_PORT = 53
        private const val UPSTREAM_TIMEOUT_MS = 2500
        private const val PROFILE_LOAD_WAIT_MS = 1500L
        private const val MAX_CONCURRENT_DNS_QUERIES = 32
        private const val LOG_PRUNE_INTERVAL = 100
        private const val MAX_STORED_LOGS = 1000
        private const val LOCAL_BLOCK_LABEL = "NXDOMAIN_LOCAL"

        private const val CHANNEL_ID = "escudo_vpn_firewall_channel"
        private const val NOTIFICATION_ID = 1001

        private val activeUpstreamDns = AtomicReference("9.9.9.9")

        private val _firewallStatus = MutableStateFlow(FirewallStatus.STANDBY)
        val firewallStatus: StateFlow<FirewallStatus> = _firewallStatus.asStateFlow()

        fun updateUpstreamDns(ip: String) {
            if (HostsListParser.isValidIpv4Address(ip)) {
                activeUpstreamDns.set(ip.trim())
            }
        }
    }
}
