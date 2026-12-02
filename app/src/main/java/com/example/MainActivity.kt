package com.example

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.credentials.CredentialManager
import androidx.lifecycle.ViewModelProvider.AndroidViewModelFactory.Companion.APPLICATION_KEY
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.example.data.model.ThemeMode
import com.example.data.remote.GeminiSecurityService
import com.example.data.remote.PythonMlServiceClient
import com.example.data.repository.MailGuardRepository
import com.example.security.configureAppCheck
import com.example.ui.auth.AuthManager
import com.example.ui.auth.AuthScreen
import com.example.ui.navigation.MailGuardAppShell
import com.example.ui.theme.MailGuardTheme
import com.example.ui.viewmodel.MailGuardViewModel
import com.example.ui.viewmodel.UiState
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.auth
import com.google.firebase.firestore.FirebaseFirestore

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Mandatory: configure App Check with launch intent before any UI or ViewModels
        configureAppCheck(this, intent)

        enableEdgeToEdge()
        setContent {
            MailGuardRoot()
        }
    }
}

@Composable
fun MailGuardRoot() {
    var currentUser by remember { mutableStateOf(Firebase.auth.currentUser) }

    DisposableEffect(Unit) {
        val listener = FirebaseAuth.AuthStateListener { firebaseAuth ->
            currentUser = firebaseAuth.currentUser
        }
        Firebase.auth.addAuthStateListener(listener)
        onDispose { Firebase.auth.removeAuthStateListener(listener) }
    }

    val user = currentUser
    if (user == null) {
        MailGuardTheme(darkTheme = false) {
            AuthScreen(
                onAuthSuccess = { currentUser = Firebase.auth.currentUser }
            )
        }
    } else {
        key(user.uid) {
            AuthenticatedWorkspace(currentUserId = user.uid)
        }
    }
}

@Composable
private fun AuthenticatedWorkspace(currentUserId: String) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val credentialManager = remember(context) { CredentialManager.create(context) }

    val viewModel: MailGuardViewModel = viewModel(
        key = currentUserId,
        factory = viewModelFactory {
            initializer {
                val app = checkNotNull(this[APPLICATION_KEY]) {
                    "APPLICATION_KEY missing from CreationExtras"
                }
                val databaseId = app.getString(R.string.firestore_database_id)
                val db = FirebaseFirestore.getInstance(databaseId)
                MailGuardViewModel(
                    repository = MailGuardRepository(db),
                    geminiService = GeminiSecurityService(),
                    mlClient = PythonMlServiceClient(),
                    currentUserId = currentUserId
                )
            }
        }
    )

    val prefsState by viewModel.preferencesState.collectAsStateWithLifecycle()
    val themeMode = (prefsState as? UiState.Success)?.data?.parsedThemeMode ?: ThemeMode.LIGHT
    val isDark = when (themeMode) {
        ThemeMode.LIGHT -> false
        ThemeMode.DARK -> true
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }

    MailGuardTheme(darkTheme = isDark) {
        MailGuardAppShell(
            viewModel = viewModel,
            onSignOut = {
                AuthManager.signOut(
                    credentialManager = credentialManager,
                    scope = scope
                )
            },
            onDeleteAccount = {
                viewModel.deleteAccount {
                    AuthManager.signOut(credentialManager = credentialManager, scope = scope)
                }
            }
        )
    }
}
