package com.example.ui.navigation

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Analytics
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.DocumentScanner
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.Gavel
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Phishing
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Report
import androidx.compose.material.icons.filled.Science
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.TableChart
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationDrawerItem
import androidx.compose.material3.PermanentDrawerSheet
import androidx.compose.material3.PermanentNavigationDrawer
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import coil.compose.AsyncImage
import com.example.data.model.SecurityNotification
import com.example.ui.components.MailGuardCopyrightFooter
import com.example.ui.screens.AiModelLaboratoryScreen
import com.example.ui.screens.AttachmentInspectorScreen
import com.example.ui.screens.BulkEmailAnalysisScreen
import com.example.ui.screens.DetectionHistoryScreen
import com.example.ui.screens.EmailHeaderAnalyzerScreen
import com.example.ui.screens.EmailScannerScreen
import com.example.ui.screens.InvestigationCentreScreen
import com.example.ui.screens.OverviewDashboardScreen
import com.example.ui.screens.PhishingIntelligenceScreen
import com.example.ui.screens.ReportsAnalyticsScreen
import com.example.ui.screens.SettingsProfileScreen
import com.example.ui.screens.SpamDetectionScreen
import com.example.ui.screens.ThreatIntelligenceScreen
import com.example.ui.screens.UrlSecurityScannerScreen
import com.example.ui.viewmodel.MailGuardViewModel
import com.example.ui.viewmodel.UiState
import kotlinx.coroutines.launch

enum class AppModule(
    val title: String,
    val shortLabel: String,
    val icon: ImageVector,
    val routeKey: String
) {
    OVERVIEW("Overview Dashboard", "Overview", Icons.Filled.Dashboard, "overview"),
    EMAIL_SCANNER("Email Scanner", "Scanner", Icons.Filled.DocumentScanner, "email_scanner"),
    PHISHING_INTEL("Phishing Intelligence", "Phishing", Icons.Filled.Phishing, "phishing_intel"),
    SPAM_DETECTION("Spam Detection", "Spam ML", Icons.Filled.Report, "spam_detection"),
    URL_SCANNER("URL Security Scanner", "URL Scan", Icons.Filled.Link, "url_scanner"),
    ATTACHMENT_INSPECTOR("Attachment Inspector", "Attachments", Icons.Filled.AttachFile, "attachment_inspector"),
    HEADER_ANALYZER("Email Header Analyzer", "Headers", Icons.Filled.Email, "header_analyzer"),
    BULK_ANALYSIS("Bulk Email Analysis", "Bulk CSV", Icons.Filled.TableChart, "bulk_analysis"),
    THREAT_INTEL("Threat Intelligence", "Threat Intel", Icons.Filled.Radar, "threat_intel"),
    INVESTIGATIONS("Investigation Centre", "Cases", Icons.Filled.Gavel, "investigations"),
    HISTORY("Detection History", "History", Icons.Filled.History, "history"),
    MODEL_LAB("AI Model Laboratory", "Model Lab", Icons.Filled.Science, "model_lab"),
    REPORTS("Reports & Analytics", "Reports", Icons.Filled.Analytics, "reports"),
    SETTINGS("Settings & Profile", "Settings", Icons.Filled.Settings, "settings")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MailGuardAppShell(
    viewModel: MailGuardViewModel,
    onSignOut: () -> Unit,
    onDeleteAccount: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val drawerState = rememberDrawerState(DrawerValue.Closed)

    var currentModule by remember { mutableStateOf(AppModule.OVERVIEW) }
    var showNotificationsSheet by remember { mutableStateOf(false) }
    var showProfileMenu by remember { mutableStateOf(false) }

    val userProfileState by viewModel.userProfileState.collectAsStateWithLifecycle()
    val preferencesState by viewModel.preferencesState.collectAsStateWithLifecycle()
    val analysesState by viewModel.analysesState.collectAsStateWithLifecycle()
    val investigationsState by viewModel.investigationsState.collectAsStateWithLifecycle()
    val notificationsState by viewModel.notificationsState.collectAsStateWithLifecycle()
    val modelMetadataState by viewModel.modelMetadataState.collectAsStateWithLifecycle()

    val emailScanState by viewModel.emailScanState.collectAsStateWithLifecycle()
    val spamDetectState by viewModel.spamDetectState.collectAsStateWithLifecycle()
    val phishingState by viewModel.phishingState.collectAsStateWithLifecycle()
    val urlScanState by viewModel.urlScanState.collectAsStateWithLifecycle()
    val attachmentState by viewModel.attachmentState.collectAsStateWithLifecycle()
    val headerState by viewModel.headerState.collectAsStateWithLifecycle()
    val bulkState by viewModel.bulkState.collectAsStateWithLifecycle()
    val bulkProgress by viewModel.bulkProgress.collectAsStateWithLifecycle()
    val threatIntelState by viewModel.threatIntelLookupState.collectAsStateWithLifecycle()
    val mlConnState by viewModel.mlConnectionStatus.collectAsStateWithLifecycle()
    val snackbarMsg by viewModel.snackbarMessage.collectAsStateWithLifecycle()

    val snackbarHostState = remember { SnackbarHostState() }
    LaunchedEffect(snackbarMsg) {
        snackbarMsg?.let {
            snackbarHostState.showSnackbar(it)
            viewModel.clearSnackbar()
        }
    }

    if (currentModule != AppModule.OVERVIEW) {
        BackHandler {
            currentModule = AppModule.OVERVIEW
        }
    }

    val notifications = (notificationsState as? UiState.Success)?.data.orEmpty()
    val unreadCount = notifications.count { !it.readFlag }
    val profile = (userProfileState as? UiState.Success)?.data

    @Composable
    fun SidebarContent(onSelect: (AppModule) -> Unit) {
        Column(
            modifier = Modifier
                .fillMaxHeight()
                .verticalScroll(rememberScrollState())
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 14.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(
                            Brush.linearGradient(
                                listOf(
                                    MaterialTheme.colorScheme.primary,
                                    MaterialTheme.colorScheme.secondary
                                )
                            )
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Filled.Shield,
                        contentDescription = "MailGuard AI Logo",
                        tint = MaterialTheme.colorScheme.onPrimary,
                        modifier = Modifier.size(22.dp)
                    )
                }
                Spacer(modifier = Modifier.width(10.dp))
                Column {
                    Text("MAILGUARD AI", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Text("Detect. Analyse. Protect.", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                }
            }
            HorizontalDivider(modifier = Modifier.padding(vertical = 6.dp))

            AppModule.entries.forEach { module ->
                NavigationDrawerItem(
                    icon = { Icon(module.icon, contentDescription = null) },
                    label = { Text(module.title, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    selected = currentModule == module,
                    onClick = { onSelect(module) },
                    modifier = Modifier.testTag("nav_${module.routeKey}")
                )
            }

            Spacer(modifier = Modifier.height(8.dp))
            HorizontalDivider(modifier = Modifier.padding(vertical = 6.dp))
            MailGuardCopyrightFooter(
                compact = true,
                modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp)
            )
        }
    }

    @Composable
    fun MainScaffold(showMenuButton: Boolean, showBottomBar: Boolean) {
        Scaffold(
            snackbarHost = { SnackbarHost(snackbarHostState) },
            topBar = {
                TopAppBar(
                    title = {
                        Column {
                            Text(
                                text = currentModule.title,
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "MAILGUARD AI",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                    },
                    navigationIcon = {
                        if (showMenuButton) {
                            IconButton(
                                onClick = { scope.launch { drawerState.open() } },
                                modifier = Modifier.testTag("open_drawer_btn")
                            ) {
                                Icon(Icons.Filled.Menu, contentDescription = "Open navigation menu")
                            }
                        }
                    },
                    actions = {
                        IconButton(
                            onClick = { showNotificationsSheet = true },
                            modifier = Modifier.testTag("notifications_btn")
                        ) {
                            BadgedBox(
                                badge = {
                                    if (unreadCount > 0) {
                                        Badge { Text(unreadCount.toString()) }
                                    }
                                }
                            ) {
                                Icon(Icons.Filled.Notifications, contentDescription = "Notifications")
                            }
                        }

                        Box {
                            IconButton(
                                onClick = { showProfileMenu = true },
                                modifier = Modifier.testTag("profile_menu_btn")
                            ) {
                                if (!profile?.photoUrl.isNullOrBlank()) {
                                    AsyncImage(
                                        model = profile!!.photoUrl,
                                        contentDescription = "User profile avatar",
                                        modifier = Modifier
                                            .size(32.dp)
                                            .clip(CircleShape),
                                        contentScale = ContentScale.Crop
                                    )
                                } else {
                                    Box(
                                        modifier = Modifier
                                            .size(32.dp)
                                            .clip(CircleShape)
                                            .background(MaterialTheme.colorScheme.primaryContainer),
                                        contentAlignment = Alignment.Center
                                    ) {
                                        Icon(
                                            Icons.Filled.Person,
                                            contentDescription = "User profile",
                                            tint = MaterialTheme.colorScheme.primary,
                                            modifier = Modifier.size(18.dp)
                                        )
                                    }
                                }
                            }
                            DropdownMenu(
                                expanded = showProfileMenu,
                                onDismissRequest = { showProfileMenu = false }
                            ) {
                                DropdownMenuItem(
                                    text = { Text(profile?.displayName ?: "Analyst") },
                                    onClick = {
                                        showProfileMenu = false
                                        currentModule = AppModule.SETTINGS
                                    },
                                    leadingIcon = { Icon(Icons.Filled.Person, contentDescription = null) }
                                )
                                DropdownMenuItem(
                                    text = { Text("Settings & Profile") },
                                    onClick = {
                                        showProfileMenu = false
                                        currentModule = AppModule.SETTINGS
                                    },
                                    leadingIcon = { Icon(Icons.Filled.Settings, contentDescription = null) }
                                )
                                DropdownMenuItem(
                                    text = { Text("Sign Out") },
                                    onClick = {
                                        showProfileMenu = false
                                        onSignOut()
                                    },
                                    leadingIcon = { Icon(Icons.AutoMirrored.Filled.Logout, contentDescription = null) }
                                )
                            }
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.surface
                    )
                )
            },
            bottomBar = {
                if (showBottomBar) {
                    val primaryTabs = listOf(
                        AppModule.OVERVIEW,
                        AppModule.EMAIL_SCANNER,
                        AppModule.URL_SCANNER,
                        AppModule.INVESTIGATIONS,
                        AppModule.HISTORY
                    )
                    NavigationBar(
                        modifier = Modifier.windowInsetsPadding(WindowInsets.navigationBars)
                    ) {
                        primaryTabs.forEach { tab ->
                            NavigationBarItem(
                                selected = currentModule == tab,
                                onClick = { currentModule = tab },
                                icon = { Icon(tab.icon, contentDescription = tab.shortLabel) },
                                label = { Text(tab.shortLabel, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                            )
                        }
                    }
                }
            },
            containerColor = MaterialTheme.colorScheme.background
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                when (currentModule) {
                    AppModule.OVERVIEW -> OverviewDashboardScreen(
                        analysesState = analysesState,
                        investigationsState = investigationsState,
                        onNavigate = { currentModule = it }
                    )
                    AppModule.EMAIL_SCANNER -> EmailScannerScreen(
                        scanState = emailScanState,
                        onScanEmail = { subj, sender, body, algo ->
                            viewModel.scanEmail(subj, sender, body, algo)
                        },
                        onCreateInvestigation = { viewModel.createInvestigationFromAnalysis(it) },
                        onFeedback = { msg -> scope.launch { snackbarHostState.showSnackbar(msg) } }
                    )
                    AppModule.PHISHING_INTEL -> PhishingIntelligenceScreen(
                        phishingState = phishingState,
                        onAnalysePhishing = { subj, sender, body ->
                            viewModel.runPhishingIntelligence(subj, sender, body)
                        }
                    )
                    AppModule.SPAM_DETECTION -> SpamDetectionScreen(
                        spamState = spamDetectState,
                        onClassifySpam = { subj, sender, body, algo ->
                            viewModel.runSpamDetection(subj, sender, body, algo)
                        }
                    )
                    AppModule.URL_SCANNER -> UrlSecurityScannerScreen(
                        urlState = urlScanState,
                        onInspectUrls = { viewModel.inspectUrls(it) }
                    )
                    AppModule.ATTACHMENT_INSPECTOR -> AttachmentInspectorScreen(
                        attachmentState = attachmentState,
                        onInspectAttachment = { cr, uri -> viewModel.inspectAttachment(cr, uri) }
                    )
                    AppModule.HEADER_ANALYZER -> EmailHeaderAnalyzerScreen(
                        headerState = headerState,
                        onAnalyzeHeaders = { viewModel.analyzeHeaders(it) }
                    )
                    AppModule.BULK_ANALYSIS -> BulkEmailAnalysisScreen(
                        bulkState = bulkState,
                        progress = bulkProgress,
                        onProcessCsv = { cr, uri -> viewModel.processBulkCsv(cr, uri) },
                        onFeedback = { msg -> scope.launch { snackbarHostState.showSnackbar(msg) } }
                    )
                    AppModule.THREAT_INTEL -> ThreatIntelligenceScreen(
                        analysesState = analysesState,
                        preferencesState = preferencesState,
                        lookupState = threatIntelState,
                        onLookupIndicator = { viewModel.lookupThreatIntel(it) }
                    )
                    AppModule.INVESTIGATIONS -> InvestigationCentreScreen(
                        investigationsState = investigationsState,
                        onUpdateInvestigation = { inv, title, notes, st, ev ->
                            viewModel.updateInvestigation(inv, title, notes, st, ev)
                        },
                        onDeleteInvestigation = { viewModel.deleteInvestigation(it) },
                        onFeedback = { msg -> scope.launch { snackbarHostState.showSnackbar(msg) } }
                    )
                    AppModule.HISTORY -> DetectionHistoryScreen(
                        analysesState = analysesState,
                        onCreateInvestigation = { viewModel.createInvestigationFromAnalysis(it) },
                        onDeleteAnalysis = { viewModel.deleteAnalysis(it) },
                        onFeedback = { msg -> scope.launch { snackbarHostState.showSnackbar(msg) } }
                    )
                    AppModule.MODEL_LAB -> AiModelLaboratoryScreen(
                        modelMetadataState = modelMetadataState,
                        preferencesState = preferencesState,
                        mlConnectionStatus = mlConnState,
                        onSyncMlService = { viewModel.testAndSyncMlService(it) },
                        onSaveMlEndpoint = { viewModel.savePreferences(it) }
                    )
                    AppModule.REPORTS -> ReportsAnalyticsScreen(
                        analysesState = analysesState,
                        onFeedback = { msg -> scope.launch { snackbarHostState.showSnackbar(msg) } }
                    )
                    AppModule.SETTINGS -> SettingsProfileScreen(
                        userProfileState = userProfileState,
                        preferencesState = preferencesState,
                        onUpdateDisplayName = { viewModel.updateDisplayName(it) },
                        onSavePreferences = { viewModel.savePreferences(it) },
                        onPurgeAllAnalyses = { viewModel.purgeAllAnalyses() },
                        onApplyRetentionCleanup = { viewModel.applyRetentionCleanup(it) },
                        onLogout = onSignOut,
                        onDeleteAccount = onDeleteAccount
                    )
                }
            }
        }
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val isExpanded = maxWidth >= 840.dp
        if (isExpanded) {
            PermanentNavigationDrawer(
                drawerContent = {
                    PermanentDrawerSheet(modifier = Modifier.width(272.dp)) {
                        SidebarContent { currentModule = it }
                    }
                }
            ) {
                MainScaffold(showMenuButton = false, showBottomBar = false)
            }
        } else {
            ModalNavigationDrawer(
                drawerState = drawerState,
                drawerContent = {
                    ModalDrawerSheet(modifier = Modifier.width(280.dp)) {
                        SidebarContent { module ->
                            currentModule = module
                            scope.launch { drawerState.close() }
                        }
                    }
                }
            ) {
                MainScaffold(showMenuButton = true, showBottomBar = true)
            }
        }
    }

    if (showNotificationsSheet) {
        ModalBottomSheet(onDismissRequest = { showNotificationsSheet = false }) {
            NotificationCenterSheetContent(
                notifications = notifications,
                onMarkRead = { viewModel.markNotificationRead(it) }
            )
        }
    }
}

@Composable
private fun NotificationCenterSheetContent(
    notifications: List<SecurityNotification>,
    onMarkRead: (String) -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp, vertical = 12.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Security Notification Centre", style = MaterialTheme.typography.titleLarge)
        if (notifications.isEmpty()) {
            Text(
                "No security alerts yet. High-risk detections will appear here automatically.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(bottom = 24.dp)
            )
        } else {
            notifications.forEach { n ->
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = if (n.readFlag) MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f)
                    else MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { if (!n.readFlag) onMarkRead(n.id) }
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(n.title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                            Text(n.parsedSeverity.label, style = MaterialTheme.typography.labelSmall)
                        }
                        Text(n.message, style = MaterialTheme.typography.bodySmall)
                        if (!n.readFlag) {
                            Text("Tap to mark as read", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                        }
                    }
                }
            }
            Spacer(modifier = Modifier.height(20.dp))
        }
    }
}
