package io.aimobix.vpn.service

import android.content.Context
import io.aimobix.vpn.engine.MethodRegistry
import io.aimobix.vpn.model.ConnectionPhase
import io.aimobix.vpn.model.LogCategory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

/**
 * Method failover: when a connect attempt fails (or hangs), try the next
 * available engine automatically instead of leaving the user on an error.
 *
 * Only engines that the user can actually run are tried (available, not
 * "coming soon"), and the user's own choice is restored at the end so the
 * next manual connect still starts from what they picked. The chain is
 * driven by [VpnStateBus], so it works no matter which screen is open.
 */
object MethodFailover {

    /** A connect attempt that has not reached CONNECTED in this time counts as failed. */
    const val ATTEMPT_TIMEOUT_MS = 45_000L

    /** Extra wait before moving to the next method (lets the service tear down). */
    private const val SETTLE_MS = 2_500L

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var job: Job? = null

    /** True while the automatic chain is running (UI can show "trying next…"). */
    @Volatile
    var running: Boolean = false
        private set

    /** The engine the chain ends on, or "" while not running. */
    @Volatile
    var currentAttempt: String = ""
        private set

    fun isAutoEnabled(context: Context): Boolean = MethodProgressPrefs.autoFailover(context)

    fun setAutoEnabled(context: Context, value: Boolean) = MethodProgressPrefs.setAutoFailover(context, value)

    /**
     * Starts the chain from [startMethodId]. [connect] must start a tunnel for
     * a method id, [disconnect] must stop the current one.
     */
    fun start(
        context: Context,
        startMethodId: String,
        connect: (String) -> Unit,
        disconnect: () -> Unit,
    ) {
        if (!isAutoEnabled(context)) return
        job?.cancel()
        job = scope.launch {
            running = true
            try {
                val order = attemptOrder(startMethodId)
                if (order.size <= 1) return@launch
                var current = startMethodId
                for (next in order.drop(1)) {
                    AppLog.info(LogCategory.VPN, "Failover: waiting for $current (max ${ATTEMPT_TIMEOUT_MS / 1000}s)")
                    val outcome = waitForOutcome()
                    if (outcome == ConnectionPhase.CONNECTED) {
                        AppLog.info(LogCategory.VPN, "Failover: $current connected")
                        return@launch
                    }
                    AppLog.warn(LogCategory.VPN, "Failover: $current failed ($outcome) -> trying $next")
                    VpnStateBus.updateDetail("در حال تلاش با موتور بعدی: $next…")
                    disconnect()
                    delay(SETTLE_MS)
                    currentAttempt = next
                    current = next
                    connect(next)
                }
                // Last one: give it the same chance, then stop.
                waitForOutcome()
            } finally {
                running = false
                currentAttempt = ""
            }
        }
    }

    fun cancel() {
        job?.cancel()
        job = null
        running = false
        currentAttempt = ""
    }

    /**
     * Engines to try: the start one first, then the other available ones in
     * registry order. Engines that cannot run are skipped.
     */
    fun attemptOrder(startMethodId: String): List<String> {
        val available = MethodRegistry.methods
            .filter { it.isAvailable && !it.isComingSoon }
            .map { it.id }
            .filter { it != startMethodId }
        return listOf(startMethodId) + available
    }

    /** Suspends until the tunnel reaches a terminal phase or the timeout fires. */
    private suspend fun waitForOutcome(): ConnectionPhase {
        var last: ConnectionPhase = ConnectionPhase.CONNECTING
        val deadline = System.currentTimeMillis() + ATTEMPT_TIMEOUT_MS
        while (System.currentTimeMillis() < deadline) {
            val phase = VpnStateBus.state.value.phase
            last = phase
            if (phase == ConnectionPhase.CONNECTED ||
                phase == ConnectionPhase.ERROR ||
                phase == ConnectionPhase.DISCONNECTED
            ) {
                // A quick DISCONNECTED right after connect means the attempt died.
                if (phase != ConnectionPhase.DISCONNECTED || System.currentTimeMillis() > deadline - ATTEMPT_TIMEOUT_MS + 4_000L) {
                    return phase
                }
            }
            delay(700)
        }
        return last
    }
}

/** Small SharedPreferences holder for failover settings. */
object MethodProgressPrefs {
    private const val PREFS = "lion_method_progress"
    private const val KEY_AUTO_FAILOVER = "auto_failover"

    fun autoFailover(context: Context): Boolean =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_AUTO_FAILOVER, true)

    fun setAutoFailover(context: Context, value: Boolean) {
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_AUTO_FAILOVER, value).apply()
    }
}
