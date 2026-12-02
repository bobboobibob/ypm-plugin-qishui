// SPDX-License-Identifier: AGPL-3.0-or-later
import * as auth from "./src/auth.js";

export async function testConnection(args) { return auth.testConnection(args); }
export async function account() { return auth.account(); }
export async function profile() { return auth.profile(); }
export async function signIn() { return auth.signIn(); }
export async function signOut() { auth.signOut(); playback.clearAudioCache(); catalog.clearCatalogCaches(); discovery.clearSessions(); }
import * as playback from "./src/playback.js";
export async function stream(args) { return playback.stream(args); }
export async function lyrics(args) { return playback.lyrics(args); }
import * as catalog from "./src/catalog.js";
export async function search(args) { return catalog.search(args); }
export async function hotSearches() { return catalog.hotSearches(); }
export async function suggest(args) { return catalog.suggest(args); }
export async function playlists() { return catalog.playlists(); }
export async function playlist(args) { return catalog.playlist(args); }
export async function liked(args) { return catalog.liked(args); }
export async function isLiked(args) { return catalog.isLiked(args); }
export async function savedAlbums(args) { return catalog.savedAlbums(args); }
export async function album(args) { return catalog.album(args); }
export async function artist(args) { return catalog.artist(args); }
export async function comments(args) { return catalog.comments(args); }
export async function recent() { return catalog.recent(); }
import * as discovery from "./src/discovery.js";
export async function home() { return discovery.home(); }
export async function browse(args) { return discovery.browse(args); }
export async function station(args) { return discovery.station(args); }
import * as mutations from "./src/mutations.js";
export async function like(args) { return mutations.like(args); }
export async function saveAlbum(args) { return mutations.saveAlbum(args); }
export async function savePlaylist(args) { return mutations.savePlaylist(args); }
export async function followArtist(args) { return mutations.followArtist(args); }
export async function createPlaylist(args) { return mutations.createPlaylist(args); }
export async function renamePlaylist(args) { return mutations.renamePlaylist(args); }
export async function deletePlaylist(args) { return mutations.deletePlaylist(args); }
export async function addToPlaylist(args) { return mutations.addToPlaylist(args); }
export async function removeFromPlaylist(args) { return mutations.removeFromPlaylist(args); }
export async function played(args) { return mutations.played(args); }
