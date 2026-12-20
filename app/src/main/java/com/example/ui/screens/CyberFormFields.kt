package com.example.ui.screens

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.example.ui.theme.AbyssSurface
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.TextSecondary

@Composable
internal fun CyberTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    placeholder: String,
    modifier: Modifier = Modifier,
    singleLine: Boolean = true
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label, style = MaterialTheme.typography.bodySmall) },
        placeholder = { Text(placeholder, style = MaterialTheme.typography.bodySmall, color = TextSecondary.copy(alpha = 0.6f)) },
        singleLine = singleLine,
        shape = RoundedCornerShape(10.dp),
        modifier = modifier.fillMaxWidth(),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = CyanPulse,
            unfocusedBorderColor = HairlineBorder,
            focusedContainerColor = AbyssSurface,
            unfocusedContainerColor = AbyssSurface,
            focusedLabelColor = CyanPulse,
            unfocusedLabelColor = TextSecondary
        )
    )
}
