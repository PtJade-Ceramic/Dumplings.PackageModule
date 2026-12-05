. (Join-Path $PSScriptRoot '..\Support\TestBootstrap.ps1')

BeforeDiscovery {
  . (Resolve-DumplingsTestModulePath 'Tests\Support\Import-DataInfrastructure.ps1')
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\Infrastructure\FileSystem.psm1') -Force
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\WinGet\WinGetManifestSchema.psm1') -Force
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\WinGet\WinGetManifestModel.psm1') -Force
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\WinGet\WinGetManifestSerialization.psm1') -Force
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\WinGet\WinGetGitHubRepo.psm1') -Force
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\WinGet\WinGetLocalRepo.psm1') -Force
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\WinGet\WinGetDownload.psm1') -Force
}

BeforeAll {
  $Script:DumplingsPreferenceBackup = $Global:DumplingsPreference
  $Global:DumplingsPreference = [ordered]@{}

  function New-TestPublishedManifests {
    return [ordered]@{
      Version   = "PackageIdentifier: Test.Package`nPackageVersion: 2.0.0`nDefaultLocale: en-US`nManifestType: version`nManifestVersion: 1.28.0`n"
      Installer = $null
      Locale    = [ordered]@{
        'en-US' = "PackageIdentifier: Test.Package`nPackageVersion: 2.0.0`nPackageLocale: en-US`nManifestType: defaultLocale`nManifestVersion: 1.28.0`n"
      }
    }
  }
}

AfterAll {
  $Global:DumplingsPreference = $Script:DumplingsPreferenceBackup
}

Describe 'New-WinGetReferenceCheckout' -Tag Unit {
  BeforeEach {
    Mock Get-WinGetGitHubPackageVersion -ModuleName WinGetLocalRepo { @('1.0.0', '1.5.0', '2.0.0') }
    Mock Read-WinGetGitHubManifests -ModuleName WinGetLocalRepo { New-TestPublishedManifests }
    Mock ConvertFrom-WinGetManifestYaml -ModuleName WinGetLocalRepo { 'staged model' }
  }

  It 'stages the published documents under the repository layout and points the preference at them' {
    $Checkout = New-WinGetReferenceCheckout -PackageIdentifier 'Test.Package' -PackageVersion '2.0.0'
    try {
      $Checkout.ReferenceVersion | Should -BeExactly '2.0.0'
      $Checkout.Backfilled | Should -BeFalse
      $Checkout.Model | Should -BeExactly 'staged model'
      $Global:DumplingsPreference['LocalRepoPath'] | Should -BeExactly $Checkout.Root
      $VersionFile = Join-Path $Checkout.VersionPath 'Test.Package.yaml'
      $VersionFile | Should -Exist
      Get-Content -LiteralPath $VersionFile -Raw | Should -BeLike '*PackageVersion: 2.0.0*'
      (Join-Path $Checkout.VersionPath 'Test.Package.locale.en-US.yaml') | Should -Exist
    } finally { $Checkout | Close-WinGetReferenceCheckout }
  }

  It 'describes an unpublished version with the newest published version of its release line' {
    $Checkout = New-WinGetReferenceCheckout -PackageIdentifier 'Test.Package' -PackageVersion '1.7.0' -ReleaseLineFallback
    try {
      $Checkout.ReferenceVersion | Should -BeExactly '1.5.0'
      $Checkout.Backfilled | Should -BeTrue
      $Checkout.VersionPath | Should -BeLike '*1.5.0'
    } finally { $Checkout | Close-WinGetReferenceCheckout }
  }

  It 'fails when the version is not published and no fallback is asked for' {
    { New-WinGetReferenceCheckout -PackageIdentifier 'Test.Package' -PackageVersion '1.7.0' } | Should -Throw '*not published*'
    $Global:DumplingsPreference.Contains('LocalRepoPath') | Should -BeFalse
  }

  It 'fails when the release line publishes nothing to describe the version' {
    { New-WinGetReferenceCheckout -PackageIdentifier 'Test.Package' -PackageVersion '3.0.0' -ReleaseLineFallback } | Should -Throw '*3.x publishes no version*'
  }
}

Describe 'Close-WinGetReferenceCheckout' -Tag Unit {
  It 'restores the preference it found and removes the staged copy' {
    $Global:DumplingsPreference['LocalRepoPath'] = 'C:\previous'
    Mock Get-WinGetGitHubPackageVersion -ModuleName WinGetLocalRepo { @('2.0.0') }
    Mock Read-WinGetGitHubManifests -ModuleName WinGetLocalRepo { New-TestPublishedManifests }
    Mock ConvertFrom-WinGetManifestYaml -ModuleName WinGetLocalRepo { 'staged model' }

    $Checkout = New-WinGetReferenceCheckout -PackageIdentifier 'Test.Package' -PackageVersion '2.0.0'
    $Root = $Checkout.Root
    $Checkout | Close-WinGetReferenceCheckout

    $Global:DumplingsPreference['LocalRepoPath'] | Should -BeExactly 'C:\previous'
    $Root | Should -Not -Exist
  }

  It 'removes the preference when the run started without one and can be closed twice' {
    $null = $Global:DumplingsPreference.Remove('LocalRepoPath')
    Mock Get-WinGetGitHubPackageVersion -ModuleName WinGetLocalRepo { @('2.0.0') }
    Mock Read-WinGetGitHubManifests -ModuleName WinGetLocalRepo { New-TestPublishedManifests }
    Mock ConvertFrom-WinGetManifestYaml -ModuleName WinGetLocalRepo { 'staged model' }

    $Checkout = New-WinGetReferenceCheckout -PackageIdentifier 'Test.Package' -PackageVersion '2.0.0'
    $Checkout | Close-WinGetReferenceCheckout
    { $Checkout | Close-WinGetReferenceCheckout } | Should -Not -Throw

    $Global:DumplingsPreference.Contains('LocalRepoPath') | Should -BeFalse
  }
}

Describe 'Get-WinGetInstallerFile' -Tag Unit {
  BeforeAll {
    $Script:DownloadedFile = Join-Path $TestDrive 'installer.exe'
    Set-Content -LiteralPath $Script:DownloadedFile -Value 'installer bytes' -NoNewline
    $Script:DownloadedSha256 = (Get-FileHash -LiteralPath $Script:DownloadedFile -Algorithm SHA256).Hash
  }

  BeforeEach {
    $Script:Task = [pscustomobject]@{ InstallerFiles = [ordered]@{} }
    Mock Invoke-WinGetInstallerDownload -ModuleName WinGetDownload { [pscustomobject]@{ DestinationPath = $Script:DownloadedFile } }
  }

  It 'downloads once and reuses the file for the next read' {
    $Entry = [ordered]@{ InstallerUrl = 'https://example.test/setup.exe'; InstallerSha256 = $Script:DownloadedSha256 }

    $First = Get-WinGetInstallerFile -Task $Script:Task -InstallerEntry $Entry
    $Second = Get-WinGetInstallerFile -Task $Script:Task -InstallerEntry $Entry

    $First | Should -BeExactly $Script:DownloadedFile
    $Second | Should -BeExactly $First
    Should -Invoke Invoke-WinGetInstallerDownload -ModuleName WinGetDownload -Times 1
  }

  It 'accepts a version that declares no hash yet' {
    $Entry = [ordered]@{ InstallerUrl = 'https://example.test/setup.exe' }
    Get-WinGetInstallerFile -Task $Script:Task -InstallerEntry $Entry | Should -BeExactly $Script:DownloadedFile
  }

  It 'rejects a download that does not match the published hash' {
    $Entry = [ordered]@{ InstallerUrl = 'https://example.test/setup.exe'; InstallerSha256 = ('0' * 64) }
    { Get-WinGetInstallerFile -Task $Script:Task -InstallerEntry $Entry } | Should -Throw '*does not match the SHA256*'
  }

  It 'rejects an entry without a URL' {
    { Get-WinGetInstallerFile -Task $Script:Task -InstallerEntry ([ordered]@{}) } | Should -Throw '*no InstallerUrl*'
  }
}
