package com.auth0.android

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

private const val SHIPRC_PATTERN = "library_version: {MAJOR}.{MINOR}.{PATCH}"

/**
 * Agent skills (`skills/<feature>/SKILL.md`).
 *
 * A release records the SDK version in every skill through `.shiprc`. That only bumps the files it
 * lists, and only when the stamp equals the last release. A skill that is unlisted or stamped with
 * another version would keep a stale version without any error, so these tests fail instead.
 */
public class SkillsTest {

    // Gradle runs unit tests from the module directory, so walk up to the repository root.
    private val root: File = generateSequence(File(System.getProperty("user.dir")).absoluteFile) { it.parentFile }
        .firstOrNull { File(it, ".shiprc").isFile }
        ?: throw IllegalStateException("No .shiprc found above ${System.getProperty("user.dir")}")

    // `.version` holds the last release (4.3.2, or 5.0.0-beta.7). The .shiprc pattern only writes
    // MAJOR.MINOR.PATCH, so compare without the prerelease.
    private val release: String = File(root, ".version").readText().trim().removePrefix("v").substringBefore('-')

    private val skills: List<String> = File(root, "skills")
        .listFiles { file -> file.isDirectory }
        ?.map { it.name }
        ?.sorted()
        .orEmpty()

    private fun frontmatter(skill: String): List<String> {
        val lines = File(root, "skills/$skill/SKILL.md").readText().lines()
        val body = lines.drop(1)
        return if (lines.firstOrNull() == "---" && body.contains("---")) body.takeWhile { it != "---" } else emptyList()
    }

    private fun field(frontmatter: List<String>, prefix: String): String? =
        frontmatter.firstOrNull { it.startsWith(prefix) }?.removePrefix(prefix)?.trim()

    @Test
    public fun `there is at least one skill`() {
        assertTrue("No skills found in ${File(root, "skills")}", skills.isNotEmpty())
    }

    @Test
    public fun `every skill has valid frontmatter and the current version`() {
        val problems = skills.flatMap { skill ->
            val fm = frontmatter(skill)
            val name = field(fm, "name: ")
            val version = field(fm, "  library_version: ")
            listOfNotNull(
                "$skill: name is $name".takeIf { name != skill },
                "$skill: missing description".takeIf { field(fm, "description: ").isNullOrEmpty() },
                "$skill: library_version is $version, expected $release".takeIf { version != release }
            )
        }
        assertEquals(emptyList<String>(), problems)
    }

    @Test
    public fun `shiprc bumps exactly the skills on disk`() {
        val files = JsonParser.parseString(File(root, ".shiprc").readText()).asJsonObject.getAsJsonObject("files")
        val listed = files.keySet().filter { it.startsWith("skills/") }.sorted()

        assertEquals(skills.map { "skills/$it/SKILL.md" }.sorted(), listed)

        // A bare [] entry would rewrite every occurrence of the version in a skill.
        val wrongPattern = listed.filter { file ->
            files.getAsJsonArray(file).map { it.asString } != listOf(SHIPRC_PATTERN)
        }
        assertEquals(emptyList<String>(), wrongPattern)
    }
}
